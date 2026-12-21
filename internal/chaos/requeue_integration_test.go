// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package chaos

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/testsupport"
)

const requeueWorkerEnv = "PROBECTL_CHAOS_REQUEUE_WORKER"

// TestKilledWorkerRecordIsRedeliveredByARealBroker (FX-48, F47): the
// dependency drill's pod_kill_requeued counter is set by the drill itself.
// Here a real Kafka broker does the requeue. A worker process in a consumer
// group receives a record and is killed (SIGKILL) inside its handler, before
// the record is committed. A new worker process in the same group receives the
// SAME broker record (same delivery ID) once the dead member's session
// expires, and acknowledges it.
func TestKilledWorkerRecordIsRedeliveredByARealBroker(t *testing.T) {
	brokers := testsupport.KafkaBrokers()
	if len(brokers) == 0 {
		testsupport.SkipOrFatal(t, "PROBECTL_TEST_KAFKA is not set")
	}
	run := uuid.NewString()[:8]
	topic, group, value := "probectl.chaos.requeue."+run, "chaos-requeue-"+run, "requeue-me-"+run
	producer, err := bus.NewKafka(brokers, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer producer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if err := producer.Publish(ctx, topic, []byte(run), []byte(value)); err != nil {
		t.Fatal(err)
	}
	if err := producer.Flush(ctx); err != nil {
		t.Fatalf("the record never reached the broker: %v", err)
	}

	start := func(mode string) (*exec.Cmd, *bufio.Scanner) {
		t.Helper()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRequeueWorkerProcess$", "-test.count=1")
		cmd.Env = append(os.Environ(), requeueWorkerEnv+"="+mode, "REQUEUE_TOPIC="+topic, "REQUEUE_GROUP="+group,
			"REQUEUE_BROKERS="+strings.Join(brokers, ","))
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stderr = io.Discard
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
		return cmd, bufio.NewScanner(out)
	}
	await := func(lines *bufio.Scanner, prefix string) string {
		t.Helper()
		found := make(chan string, 1)
		go func() {
			for lines.Scan() {
				if line := lines.Text(); strings.HasPrefix(line, prefix) {
					found <- line
					return
				}
			}
			close(found)
		}()
		select {
		case line, ok := <-found:
			if !ok {
				t.Fatalf("the worker exited before printing %q", prefix)
			}
			return line
		case <-ctx.Done():
			t.Fatalf("no %q line before the deadline", prefix)
		}
		return ""
	}

	first, firstOut := start("hang")
	got := await(firstOut, "got ")
	if !strings.HasSuffix(got, " "+value) {
		t.Fatalf("the first worker received %q", got)
	}
	// Killed inside its handler, after more than one 5-second commit interval:
	// a consumer that committed what it polled on a timer, rather than what
	// its handler finished, would already have committed past the record.
	time.Sleep(7 * time.Second)
	if err := first.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = first.Wait()

	second, secondOut := start("ack")
	again := await(secondOut, "got ")
	if again != got {
		t.Fatalf("the broker did not redeliver the killed worker's record: first %q, then %q", got, again)
	}
	await(secondOut, "acked")
	if err := second.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	t.Logf("CHAOS_REQUEUE_RESULT killed=1 redelivered=1 delivery=%q", strings.Fields(got)[1])
}

// TestRequeueWorkerProcess is the worker the requeue test starts as a
// separate process; it does nothing in a normal test run.
func TestRequeueWorkerProcess(t *testing.T) {
	mode := os.Getenv(requeueWorkerEnv)
	if mode == "" {
		t.Skip("helper process for TestKilledWorkerRecordIsRedeliveredByARealBroker")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	// A short session lets the group notice the killed member within seconds.
	consumer, err := bus.NewKafka(strings.Split(os.Getenv("REQUEUE_BROKERS"), ","), 0,
		kgo.SessionTimeout(6*time.Second), kgo.HeartbeatInterval(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer consumer.Close()
	err = consumer.Subscribe(ctx, os.Getenv("REQUEUE_TOPIC"), os.Getenv("REQUEUE_GROUP"),
		func(ctx context.Context, msg bus.Message) error {
			fmt.Printf("got %s %s\n", msg.DeliveryID, msg.Value)
			if mode == "hang" {
				<-ctx.Done() // the parent kills this process here
				return ctx.Err()
			}
			fmt.Println("acked")
			return nil
		})
	if err != nil && ctx.Err() == nil {
		t.Fatal(err)
	}
}
