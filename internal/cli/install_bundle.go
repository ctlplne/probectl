// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/ctlplne/probectl/internal/crypto"
)

// The deployment bundle is the one signed download a customer needs: the
// installer CLI, both Helm charts, every sensor package, the Ansible role, the
// Terraform modules and the RMM script. bundle.json is its signed ledger. The
// release workflow signs bundle.json keyless; this file checks that signature
// against the exact release tag identity and then checks every file's SHA-256
// against the ledger. Nothing in the bundle is used before both checks pass.
const (
	installBundleSchema   = "probectl.io/deploy-bundle/v1"
	installBundleManifest = "bundle.json"
	installBundleProof    = "bundle.json.sigstore.json"
	installBundleRoot     = "trusted-root.json"
	installBundleIssuer   = "https://token.actions.githubusercontent.com"
	installBundleMaxFiles = 4096
)

type installBundle struct {
	Schema  string              `json:"schema"`
	Version string              `json:"version"`
	Kind    string              `json:"kind"` // deploy | airgap
	Images  map[string]string   `json:"images"`
	Files   []installBundleFile `json:"files"`

	dir string
}

type installBundleFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

var (
	installSHA256   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	installImageRef = regexp.MustCompile(`^[a-z0-9][a-z0-9./:_-]{0,200}@sha256:[0-9a-f]{64}$`)
)

// installSignerIdentity is the only identity a bundle may carry by default:
// the release workflow of this repository, run for exactly this version's tag.
func installSignerIdentity(version string) string {
	return "https://github.com/ctlplne/probectl/.github/workflows/release.yml@refs/tags/v" + version
}

func installBundleUnsigned(path string) bool {
	switch path {
	case installBundleManifest, installBundleProof, installBundleManifest + ".sig", installBundleManifest + ".pem":
		return true
	}
	return false
}

func hashInstallFile(path string) (string, int64, error) {
	f, err := os.Open(path) // #nosec G304 -- bundle path validated by the caller
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	sum, err := crypto.HashReader(f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(sum), info.Size(), nil
}

// walkInstallBundle lists the regular files under dir as slash-separated
// relative paths. A symlink or special file is an error: a bundle that points
// outside itself cannot be described by a digest ledger.
func walkInstallBundle(dir string) ([]string, error) {
	var paths []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("bundle contains a non-regular file: %s", rel)
		}
		paths = append(paths, filepath.ToSlash(rel))
		if len(paths) > installBundleMaxFiles {
			return errors.New("bundle holds more files than a release can contain")
		}
		return nil
	})
	sort.Strings(paths)
	return paths, err
}

// sealInstallBundle writes bundle.json for an assembled bundle directory. The
// release workflow runs it, then signs the result; a private mirror may run it
// for its own pipeline and name its own signer at verification time.
func sealInstallBundle(dir, version, kind string) error {
	if !installVersion.MatchString(version) || (kind != "deploy" && kind != "airgap") {
		return errors.New("seal needs a release version and kind deploy or airgap")
	}
	images, err := readInstallBundleImages(filepath.Join(dir, "IMAGE-VERIFICATION.txt"))
	if err != nil {
		return err
	}
	paths, err := walkInstallBundle(dir)
	if err != nil {
		return err
	}
	b := installBundle{Schema: installBundleSchema, Version: version, Kind: kind, Images: images}
	for _, rel := range paths {
		if installBundleUnsigned(rel) {
			continue
		}
		sum, size, err := hashInstallFile(filepath.Join(dir, filepath.FromSlash(rel)))
		if err != nil {
			return err
		}
		b.Files = append(b.Files, installBundleFile{Path: rel, SHA256: sum, Size: size})
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, installBundleManifest), append(data, '\n'), 0o644) // #nosec G306 -- public ledger
}

// readInstallBundleImages reads the "<component> <repo>@sha256:<digest>" ledger
// the bundle builder writes after it verified each image signature.
func readInstallBundleImages(path string) (map[string]string, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- fixed name inside the bundle
	if err != nil {
		return nil, errors.New("bundle is missing its verified image digest ledger (IMAGE-VERIFICATION.txt)")
	}
	images := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || !installName.MatchString(fields[0]) || !installImageRef.MatchString(fields[1]) {
			return nil, errors.New("image digest ledger has a malformed line")
		}
		images[fields[0]] = fields[1]
	}
	return images, nil
}

// openInstallBundle verifies a bundle directory end to end and returns its
// ledger. signer is an exact certificate identity; empty means the official
// release identity for version.
func openInstallBundle(dir, version, signer string, stderr io.Writer) (*installBundle, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	b, err := readInstallBundleManifest(abs)
	if err != nil {
		return nil, err
	}
	if version != "" && b.Version != version {
		return nil, fmt.Errorf("bundle is release %s, but the plan pins %s", b.Version, version)
	}
	if err := verifyInstallBundleSignature(abs, b.Version, signer, stderr); err != nil {
		return nil, err
	}
	if err := b.verifyAll(); err != nil {
		return nil, err
	}
	return b, nil
}

func readInstallBundleManifest(dir string) (*installBundle, error) {
	data, err := os.ReadFile(filepath.Join(dir, installBundleManifest)) // #nosec G304 -- fixed name inside the bundle
	if err != nil {
		return nil, fmt.Errorf("%s is not a probectl deployment bundle (no %s)", dir, installBundleManifest)
	}
	if len(data) > 4<<20 {
		return nil, errors.New("bundle ledger exceeds 4 MiB")
	}
	var b installBundle
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("bundle ledger: %w", err)
	}
	if b.Schema != installBundleSchema || !installVersion.MatchString(b.Version) || (b.Kind != "deploy" && b.Kind != "airgap") {
		return nil, errors.New("bundle ledger has an unknown schema, version or kind")
	}
	if len(b.Files) == 0 || len(b.Files) > installBundleMaxFiles {
		return nil, errors.New("bundle ledger lists no files or too many")
	}
	seen := map[string]bool{}
	for _, f := range b.Files {
		clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(f.Path)))
		if f.Path == "" || clean != f.Path || strings.HasPrefix(clean, "../") || clean == ".." || filepath.IsAbs(f.Path) ||
			!installSHA256.MatchString(f.SHA256) || f.Size < 0 || seen[f.Path] || installBundleUnsigned(f.Path) {
			return nil, fmt.Errorf("bundle ledger has an unsafe or duplicate entry: %q", f.Path)
		}
		seen[f.Path] = true
	}
	for name, ref := range b.Images {
		if !installName.MatchString(name) || !installImageRef.MatchString(ref) {
			return nil, fmt.Errorf("bundle ledger has a malformed image reference for %q", name)
		}
	}
	if b.dir, err = filepath.Abs(dir); err != nil { // the plan records it, and Ansible runs elsewhere
		return nil, err
	}
	return &b, nil
}

// verifyInstallBundleSignature checks bundle.json against the Sigstore proof
// shipped beside it. It runs cosign offline with the bundle's own TUF-verified
// trust root, so it needs no network on either side of an air gap. The trust
// anchor is therefore the customer's one verification of the outer archive;
// this check proves the extracted tree is the tree that archive carried.
func verifyInstallBundleSignature(dir, version, signer string, stderr io.Writer) error {
	cosign, err := exec.LookPath("cosign")
	if err != nil {
		return errors.New("cosign is required on the deployment controller to verify the bundle signature")
	}
	for _, name := range []string{installBundleProof, installBundleRoot} {
		if info, err := os.Lstat(filepath.Join(dir, name)); err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("bundle is missing %s; refusing to use unsigned deployment inputs", name)
		}
	}
	if signer == "" {
		signer = installSignerIdentity(version)
	}
	command := exec.Command(cosign, "verify-blob", "--offline", "--new-bundle-format", // #nosec G204 -- fixed executable, validated paths
		"--trusted-root", filepath.Join(dir, installBundleRoot),
		"--bundle", filepath.Join(dir, installBundleProof),
		"--certificate-oidc-issuer", installBundleIssuer,
		"--certificate-identity", signer,
		filepath.Join(dir, installBundleManifest))
	var detail bytes.Buffer
	command.Env, command.Stdout, command.Stderr = installPublicEnv(), io.Discard, &detail
	if err := command.Run(); err != nil {
		if stderr != nil {
			_, _ = stderr.Write(detail.Bytes())
		}
		return fmt.Errorf("bundle signature did not verify for signer %s", signer)
	}
	return nil
}

// verifyAll checks every ledger entry and refuses any file the ledger does not
// list. An extra file is as much a tamper signal as a changed one.
func (b *installBundle) verifyAll() error {
	onDisk, err := walkInstallBundle(b.dir)
	if err != nil {
		return err
	}
	listed := map[string]bool{}
	for _, f := range b.Files {
		listed[f.Path] = true
	}
	for _, rel := range onDisk {
		if !listed[rel] && !installBundleUnsigned(rel) {
			return fmt.Errorf("bundle contains a file its signed ledger does not list: %s", rel)
		}
	}
	paths := make([]string, 0, len(b.Files))
	for _, f := range b.Files {
		paths = append(paths, f.Path)
	}
	return b.verifyFiles(paths...)
}

// verifyFiles re-checks named files against the signed ledger. Every step that
// hands a file to Helm, Ansible or Terraform calls it first, so a file changed
// after planning is caught before it is used.
func (b *installBundle) verifyFiles(paths ...string) error {
	index := map[string]installBundleFile{}
	for _, f := range b.Files {
		index[f.Path] = f
	}
	for _, rel := range paths {
		want, ok := index[rel]
		if !ok {
			return fmt.Errorf("this bundle does not carry %s", rel)
		}
		full := filepath.Join(b.dir, filepath.FromSlash(rel))
		if info, err := os.Lstat(full); err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("bundle file is missing or not a regular file: %s", rel)
		}
		sum, size, err := hashInstallFile(full)
		if err != nil {
			return err
		}
		if sum != want.SHA256 || size != want.Size {
			return fmt.Errorf("bundle file does not match its signed digest: %s", rel)
		}
	}
	return nil
}

func (b *installBundle) has(rel string) bool {
	for _, f := range b.Files {
		if f.Path == rel {
			return true
		}
	}
	return false
}

func (b *installBundle) digest(rel string) string {
	for _, f := range b.Files {
		if f.Path == rel {
			return f.SHA256
		}
	}
	return ""
}

func (b *installBundle) path(rel string) string {
	return filepath.Join(b.dir, filepath.FromSlash(rel))
}

// ledgerDigest names the exact ledger a plan was made from. apply refuses a
// bundle directory whose ledger has changed since planning.
func (b *installBundle) ledgerDigest() (string, error) {
	sum, _, err := hashInstallFile(filepath.Join(b.dir, installBundleManifest))
	return sum, err
}
