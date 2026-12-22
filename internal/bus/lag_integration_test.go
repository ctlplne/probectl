// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package bus

import (
	"fmt"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/testsupport"
)

// The same proof as TestKafkaLagShowsAStuckConsumer, against the brokers a
// deployment runs.
func TestLagShowsAStuckConsumerOnRealBrokers(t *testing.T) {
	run := fmt.Sprint(time.Now().UnixNano())
	busy, idle := "probectl.test-"+run+".lag-busy", "probectl.test-"+run+".lag-idle"
	t.Run("nats", func(t *testing.T) {
		b := testNATS(t)
		defer func() { _ = b.Close() }()
		b.every = 100 * time.Millisecond
		proveLagShowsAStuckConsumer(t, b, busy, idle, run)
	})
	t.Run("kafka", func(t *testing.T) {
		brokers := testsupport.KafkaBrokers()
		if len(brokers) == 0 {
			testsupport.SkipOrFatal(t, "no Kafka brokers configured")
		}
		b, err := NewKafka(brokers, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = b.Close() }()
		if _, err := b.EnsureTopics(t.Context(), []string{busy, idle}, 2, 1); err != nil {
			t.Fatal(err)
		}
		b.every = 200 * time.Millisecond
		proveLagShowsAStuckConsumer(t, b, busy, idle, run)
	})
}
