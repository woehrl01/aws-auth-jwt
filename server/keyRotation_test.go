package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"
)

const testNamespace = "auth"

var testRotationSettings = keyRotationSettings{
	enabled:          true,
	namespace:        testNamespace,
	secretPrefix:     "aws-auth-jwt",
	interval:         10 * time.Hour,
	prePublish:       1 * time.Hour,
	retentionGrace:   30 * time.Minute,
	leaseName:        "aws-auth-jwt-key-rotation",
	identity:         "pod-a",
	importPrivateKey: "tls.key",
	importPublicKey:  "tls.crt",
}

var testTokenTTL = 1 * time.Hour

func testKey(t *testing.T, name string, activeAt time.Time) *managedKey {
	t.Helper()
	private, public, err := generateKeyPair(algRS256)
	if err != nil {
		t.Fatal(err)
	}
	material, err := getKeyMaterialFromKeys(private, public)
	if err != nil {
		t.Fatal(err)
	}
	return &managedKey{name: name, activeAt: activeAt, createdAt: activeAt, material: material}
}

func TestPlanRotation(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cfg := testRotationSettings
	k1 := testKey(t, "k1", t0)
	k2 := testKey(t, "k2", t0.Add(cfg.interval))

	tests := []struct {
		name           string
		ring           keyRing
		now            time.Time
		wantCreate     bool
		wantCreateAt   time.Time
		wantDeleteKeys []string
	}{
		{
			name:         "bootstrap creates an immediately active key",
			ring:         nil,
			now:          t0,
			wantCreate:   true,
			wantCreateAt: t0,
		},
		{
			name: "nothing to do while the key is young",
			ring: keyRing{k1},
			now:  t0.Add(cfg.interval - cfg.prePublish - time.Second),
		},
		{
			name:         "new key is pre-published before the interval ends",
			ring:         keyRing{k1},
			now:          t0.Add(cfg.interval - cfg.prePublish),
			wantCreate:   true,
			wantCreateAt: t0.Add(cfg.interval),
		},
		{
			name: "pending key prevents another creation and keeps the old key",
			ring: keyRing{k1, k2},
			now:  t0.Add(cfg.interval - time.Minute),
		},
		{
			name: "retired key is kept while tokens signed with it may be valid",
			ring: keyRing{k1, k2},
			now:  t0.Add(cfg.interval + testTokenTTL + cfg.retentionGrace - time.Second),
		},
		{
			name:           "retired key is deleted after token ttl and grace",
			ring:           keyRing{k1, k2},
			now:            t0.Add(cfg.interval + testTokenTTL + cfg.retentionGrace),
			wantDeleteKeys: []string{"k1"},
		},
		{
			name:           "after a long outage the old key is deleted and a new one pre-published",
			ring:           keyRing{k1, k2},
			now:            t0.Add(5 * cfg.interval),
			wantCreate:     true,
			wantCreateAt:   t0.Add(5*cfg.interval + cfg.prePublish),
			wantDeleteKeys: []string{"k1"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plan := planRotation(newKeyRing(tt.ring), tt.now, cfg, testTokenTTL)
			if plan.create != tt.wantCreate {
				t.Fatalf("create = %v, want %v", plan.create, tt.wantCreate)
			}
			if tt.wantCreate && !plan.createActiveAt.Equal(tt.wantCreateAt) {
				t.Errorf("createActiveAt = %s, want %s", plan.createActiveAt, tt.wantCreateAt)
			}
			if len(plan.delete) != len(tt.wantDeleteKeys) {
				t.Fatalf("delete = %v, want %v", plan.delete, tt.wantDeleteKeys)
			}
			for i := range plan.delete {
				if plan.delete[i] != tt.wantDeleteKeys[i] {
					t.Errorf("delete = %v, want %v", plan.delete, tt.wantDeleteKeys)
				}
			}
		})
	}
}

// Shortening the token lifetime must not delete a key that longer-lived tokens issued
// earlier were signed with.
func TestPlanRotationUsesRecordedTokenTTL(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cfg := testRotationSettings
	k1 := testKey(t, "k1", t0)
	k1.maxTokenTTL = 24 * time.Hour
	k2 := testKey(t, "k2", t0.Add(cfg.interval))
	ring := newKeyRing([]*managedKey{k1, k2})

	// configured lifetime is now only 1h (testTokenTTL)
	if plan := planRotation(ring, t0.Add(cfg.interval+testTokenTTL+cfg.retentionGrace), cfg, testTokenTTL); len(plan.delete) != 0 {
		t.Fatalf("key deleted while 24h tokens may still be valid: %v", plan.delete)
	}
	if plan := planRotation(ring, t0.Add(cfg.interval+24*time.Hour+cfg.retentionGrace), cfg, testTokenTTL); len(plan.delete) != 1 {
		t.Fatalf("expected key to be deleted after the recorded lifetime, got %v", plan.delete)
	}
}

func TestRecordTokenTTLOnlyGrows(t *testing.T) {
	ctx := context.Background()
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	client := fake.NewSimpleClientset()
	p := startTestProvider(t, client, clock, testRotationSettings) // tokenTTL 1h
	if err := p.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "bootstrap key", func() bool { return p.ready() == nil })
	recordedTTL := func() string {
		return listKeySecrets(t, client)[0].Annotations[keySecretAnnotationTokenTTL]
	}
	if got := recordedTTL(); got != testTokenTTL.String() {
		t.Fatalf("expected the creating instance to record its lifetime, got %q", got)
	}

	// an instance with a longer lifetime (e.g. new config during a rollout) raises it
	longer := startTestProvider(t, client, clock, testRotationSettings)
	longer.tokenTTL = 24 * time.Hour
	// until its lifetime is recorded, it must not issue tokens that could outlive the key
	if _, err := longer.signingKey(); err == nil {
		t.Fatal("expected signing to be refused before the token lifetime is recorded")
	}
	// it still serves the JWKS meanwhile
	if err := longer.ready(); err != nil {
		t.Fatalf("expected ready before the token lifetime is recorded: %s", err)
	}
	if err := longer.recordTokenTTL(ctx); err != nil {
		t.Fatal(err)
	}
	if got := recordedTTL(); got != "24h0m0s" {
		t.Fatalf("expected recorded lifetime 24h, got %q", got)
	}
	waitFor(t, "longer instance can sign", func() bool { _, err := longer.signingKey(); return err == nil })

	// an instance with a shorter lifetime never lowers it
	waitFor(t, "updated annotation in cache", func() bool {
		key, _ := p.signingKey()
		return key != nil && (*p.ring.Load())[0].maxTokenTTL == 24*time.Hour
	})
	if err := p.recordTokenTTL(ctx); err != nil {
		t.Fatal(err)
	}
	if got := recordedTTL(); got != "24h0m0s" {
		t.Fatalf("recorded lifetime must not shrink, got %q", got)
	}

	// not even if its parsed ring still has the old value while the cache is newer
	shorter := startTestProvider(t, client, clock, testRotationSettings)
	shorter.tokenTTL = 2 * time.Hour
	waitFor(t, "ring of shorter instance", func() bool { return len(*shorter.ring.Load()) == 1 })
	outdated := *(*shorter.ring.Load())[0]
	outdated.maxTokenTTL = time.Hour
	shorter.ring.Store(&keyRing{&outdated})
	if err := shorter.recordTokenTTL(ctx); err != nil {
		t.Fatal(err)
	}
	if got := recordedTTL(); got != "24h0m0s" {
		t.Fatalf("recorded lifetime must not shrink based on an outdated ring, got %q", got)
	}
}

func TestKubernetesKeyProviderImportFailsOnMissingSources(t *testing.T) {
	t.Run("missing secret", func(t *testing.T) {
		cfg := testRotationSettings
		cfg.importSecret = "does-not-exist"
		client := fake.NewSimpleClientset()
		p := startTestProvider(t, client, &fakeClock{now: time.Now()}, cfg)
		if err := p.reconcile(context.Background()); err == nil {
			t.Fatal("expected an error for a missing import secret")
		}
		if n := len(listKeySecrets(t, client)); n != 0 {
			t.Fatalf("expected no key to be generated, got %d", n)
		}
	})
	t.Run("missing files", func(t *testing.T) {
		cfg := testRotationSettings
		cfg.importPrivateKeyFile = t.TempDir() + "/tls.key"
		cfg.importPublicKeyFile = t.TempDir() + "/tls.crt"
		client := fake.NewSimpleClientset()
		p := startTestProvider(t, client, &fakeClock{now: time.Now()}, cfg)
		if err := p.reconcile(context.Background()); err == nil {
			t.Fatal("expected an error for unreadable key files")
		}
		if n := len(listKeySecrets(t, client)); n != 0 {
			t.Fatalf("expected no key to be generated, got %d", n)
		}
	})
}

func TestKeyRingCurrent(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	k1 := testKey(t, "k1", t0)
	k2 := testKey(t, "k2", t0.Add(time.Hour))
	ring := newKeyRing([]*managedKey{k2, k1})

	if got := ring.current(t0.Add(time.Minute)); got != k1 {
		t.Errorf("expected k1 before k2 is active, got %s", got.name)
	}
	if got := ring.current(t0.Add(time.Hour)); got != k2 {
		t.Errorf("expected k2 once active, got %s", got.name)
	}
	if got := ring.current(t0.Add(-time.Hour)); got != k1 {
		t.Errorf("expected fallback to the next key to activate, got %s", got.name)
	}
	if got := (keyRing{}).current(t0); got != nil {
		t.Errorf("expected nil for empty ring")
	}
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// startTestProvider starts only the informer, reconcile is driven by the test.
func startTestProvider(t *testing.T, client *fake.Clientset, clock *fakeClock, cfg keyRotationSettings) *kubernetesKeyProvider {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())

	p := newKubernetesKeyProvider(client, cfg, testTokenTTL)
	p.now = clock.Now
	// cleanups run in reverse order: stop the informers, then wait for them
	t.Cleanup(p.factory.Shutdown)
	t.Cleanup(cancel)
	p.factory.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), p.synced) {
		t.Fatal("cache did not sync")
	}
	confirmFresh(t, p)
	return p
}

// confirmFresh waits until the informer cache matches the API server.
func confirmFresh(t *testing.T, p *kubernetesKeyProvider) {
	t.Helper()
	waitFor(t, "fresh key cache", func() bool { return p.checkFreshness(context.Background()) == nil })
}

// advance moves the clock forward like time passing on a healthy instance, which
// confirms its cache every minute.
func advance(t *testing.T, p *kubernetesKeyProvider, clock *fakeClock, d time.Duration) {
	t.Helper()
	clock.Advance(d)
	confirmFresh(t, p)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func publishedKeyIDs(p keyProvider) []string {
	ids := []string{}
	for _, k := range p.verificationKeys() {
		ids = append(ids, k.keyID)
	}
	return ids
}

func listKeySecrets(t *testing.T, client *fake.Clientset) []corev1.Secret {
	t.Helper()
	list, err := client.CoreV1().Secrets(testNamespace).List(context.Background(), metav1.ListOptions{
		LabelSelector: keySecretSelector(testRotationSettings.secretPrefix).String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return list.Items
}

func TestKubernetesKeyProviderLifecycle(t *testing.T) {
	ctx := context.Background()
	cfg := testRotationSettings
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	client := fake.NewSimpleClientset()
	p := startTestProvider(t, client, clock, cfg)

	if err := p.ready(); err == nil {
		t.Fatal("provider must not be ready without keys")
	}
	if _, err := p.signingKey(); err == nil {
		t.Fatal("expected error without keys")
	}

	// bootstrap
	if err := p.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "bootstrap key", func() bool { return len(p.verificationKeys()) == 1 })
	first, err := p.signingKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ready(); err != nil {
		t.Fatal(err)
	}

	// reconciling again must not create another key
	if err := p.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(listKeySecrets(t, client)); n != 1 {
		t.Fatalf("expected 1 key secret, got %d", n)
	}

	// pre-publish the next key: visible in JWKS, but not used for signing yet
	advance(t, p, clock, cfg.interval-cfg.prePublish)
	if err := p.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "pre-published key", func() bool { return len(p.verificationKeys()) == 2 })
	if current, _ := p.signingKey(); current.keyID != first.keyID {
		t.Fatal("pre-published key must not be used for signing yet")
	}

	// activation of the new key
	advance(t, p, clock, cfg.prePublish)
	second, _ := p.signingKey()
	if second.keyID == first.keyID {
		t.Fatal("expected the new key to be used for signing once active")
	}
	if ids := publishedKeyIDs(p); ids[0] != second.keyID || ids[1] != first.keyID {
		t.Fatalf("expected the newest key first and the retired key still published, got %v", ids)
	}

	// retired key is still needed for tokens issued just before the switch
	advance(t, p, clock, testTokenTTL+cfg.retentionGrace-time.Minute)
	if err := p.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(listKeySecrets(t, client)); n != 2 {
		t.Fatalf("retired key deleted too early, %d secrets left", n)
	}

	// cleanup
	advance(t, p, clock, time.Minute)
	if err := p.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "cleanup of retired key", func() bool { return len(p.verificationKeys()) == 1 })
	if ids := publishedKeyIDs(p); ids[0] != second.keyID {
		t.Fatalf("expected only the current key to remain, got %v", ids)
	}
	if n := len(listKeySecrets(t, client)); n != 1 {
		t.Fatalf("expected 1 key secret after cleanup, got %d", n)
	}
}

func TestKubernetesKeyProviderImportsLegacySecret(t *testing.T) {
	ctx := context.Background()
	private, public, err := generateKeyPair(algRS256)
	if err != nil {
		t.Fatal(err)
	}
	legacy, _ := getKeyMaterialFromKeys(private, public)

	client := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "issuer-certificate", Namespace: testNamespace},
		Data:       map[string][]byte{"tls.key": private, "tls.crt": public},
	})

	cfg := testRotationSettings
	cfg.importSecret = "issuer-certificate"
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	p := startTestProvider(t, client, clock, cfg)

	if err := p.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "imported key", func() bool { return len(p.verificationKeys()) == 1 })

	key, _ := p.signingKey()
	if key.keyID != legacy.private.keyID {
		t.Fatalf("imported key must keep its key id: got %s, want %s", key.keyID, legacy.private.keyID)
	}

	// the legacy secret itself is never touched and does not count as a managed key
	if _, err := client.CoreV1().Secrets(testNamespace).Get(ctx, "issuer-certificate", metav1.GetOptions{}); err != nil {
		t.Fatalf("legacy secret must not be deleted: %s", err)
	}
	if n := len(listKeySecrets(t, client)); n != 1 {
		t.Fatalf("expected 1 managed key secret, got %d", n)
	}
}

// Once imported, the legacy key pair must not come back, even if every managed key
// secret is lost while the import configuration is still in place.
func TestKubernetesKeyProviderImportsLegacyKeyOnlyOnce(t *testing.T) {
	ctx := context.Background()
	private, public, err := generateKeyPair(algRS256)
	if err != nil {
		t.Fatal(err)
	}
	legacy, _ := getKeyMaterialFromKeys(private, public)

	client := fake.NewSimpleClientset(
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "issuer-certificate", Namespace: testNamespace},
			Data:       map[string][]byte{"tls.key": private, "tls.crt": public},
		},
		// held by the leader in a real deployment
		&coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: testRotationSettings.leaseName, Namespace: testNamespace}},
	)

	cfg := testRotationSettings
	cfg.importSecret = "issuer-certificate"
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	p := startTestProvider(t, client, clock, cfg)

	if err := p.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "imported key", func() bool { return len(p.verificationKeys()) == 1 })
	if key, _ := p.signingKey(); key.keyID != legacy.private.keyID {
		t.Fatalf("first bootstrap must import the legacy key")
	}
	lease, err := client.CoordinationV1().Leases(testNamespace).Get(ctx, cfg.leaseName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	imported := lease.Annotations[leaseAnnotationLegacyImported]
	if imported == "" {
		t.Fatal("the import must be recorded on the Lease")
	}

	// lose every managed key
	for _, s := range listKeySecrets(t, client) {
		if err := client.CoreV1().Secrets(testNamespace).Delete(ctx, s.Name, metav1.DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	p.mu.Lock()
	p.created = map[string]*managedKey{}
	p.mu.Unlock()
	waitFor(t, "empty key cache", func() bool { return len(p.planningRing()) == 0 })
	confirmFresh(t, p)

	logs := captureLog(t)
	if err := p.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "new bootstrap key", func() bool { _, err := p.signingKey(); return err == nil })
	if key, _ := p.signingKey(); key.keyID == legacy.private.keyID {
		t.Fatal("the legacy key must not be imported a second time")
	}
	if !strings.Contains(logs.String(), "already imported as "+imported) {
		t.Fatalf("expected a warning naming the earlier import, got:\n%s", logs.String())
	}
}

// captureLog redirects the global logger into a buffer for the duration of the test.
func captureLog(t *testing.T) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	out, level := log.StandardLogger().Out, log.GetLevel()
	log.SetOutput(buf)
	log.SetLevel(log.InfoLevel)
	t.Cleanup(func() {
		log.SetOutput(out)
		log.SetLevel(level)
	})
	return buf
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestKubernetesKeyProviderLogsImportedKeyID(t *testing.T) {
	private, public, err := generateKeyPair(algRS256)
	if err != nil {
		t.Fatal(err)
	}
	legacy, _ := getKeyMaterialFromKeys(private, public)
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/tls.key", private, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/tls.crt", public, 0o600); err != nil {
		t.Fatal(err)
	}

	for name, cfg := range map[string]keyRotationSettings{
		"secret": func() keyRotationSettings { c := testRotationSettings; c.importSecret = "issuer-certificate"; return c }(),
		"files": func() keyRotationSettings {
			c := testRotationSettings
			c.importPrivateKeyFile, c.importPublicKeyFile = dir+"/tls.key", dir+"/tls.crt"
			return c
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			client := fake.NewSimpleClientset(&corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "issuer-certificate", Namespace: testNamespace},
				Data:       map[string][]byte{"tls.key": private, "tls.crt": public},
			})
			logs := captureLog(t)
			p := startTestProvider(t, client, &fakeClock{now: time.Now()}, cfg)
			if err := p.reconcile(context.Background()); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "imported key", func() bool { return p.ready() == nil })
			if k, _ := p.signingKey(); k == nil || k.keyID != legacy.private.keyID {
				t.Fatal("imported key must keep its key id")
			}
			if !strings.Contains(logs.String(), "kid "+legacy.public.keyID) {
				t.Fatalf("expected the imported kid to be logged, got:\n%s", logs.String())
			}
		})
	}
}

// Once the namespace holds any managed key secret, the legacy key pair must not be
// imported (again): it may have been rotated out long ago.
func TestKubernetesKeyProviderDoesNotReimportLegacyKey(t *testing.T) {
	private, public, err := generateKeyPair(algRS256)
	if err != nil {
		t.Fatal(err)
	}
	legacy, _ := getKeyMaterialFromKeys(private, public)
	legacySecret := func() *corev1.Secret {
		return &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "issuer-certificate", Namespace: testNamespace},
			Data:       map[string][]byte{"tls.key": private, "tls.crt": public},
		}
	}
	otherPrivate, otherPublic, err := generateKeyPair(algRS256)
	if err != nil {
		t.Fatal(err)
	}
	managedSecret := func(prefix string, private, public []byte) *corev1.Secret {
		// active in the past, so the name does not collide with the bootstrap key
		activeAt := time.Now().Add(-time.Hour)
		s := newKeySecret(prefix, activeAt, activeAt, testTokenTTL, private, public)
		s.Namespace = testNamespace
		return s
	}

	withSecret := testRotationSettings
	withSecret.importSecret = "issuer-certificate"
	withFiles := testRotationSettings
	withFiles.importPrivateKeyFile = t.TempDir() + "/missing.key" // never read
	withFiles.importPublicKeyFile = t.TempDir() + "/missing.crt"

	tests := []struct {
		name     string
		cfg      keyRotationSettings
		existing *corev1.Secret
	}{
		{
			name:     "import secret, key of another key set in the namespace",
			cfg:      withSecret,
			existing: managedSecret("other", otherPrivate, otherPublic),
		},
		{
			name:     "import files, key of another key set in the namespace",
			cfg:      withFiles,
			existing: managedSecret("other", otherPrivate, otherPublic),
		},
		{
			name: "import secret, invalid managed key of the own key set",
			cfg:  withSecret,
			// ignored by the key ring, so the provider bootstraps, but it proves
			// the key set was managed before
			existing: managedSecret(testRotationSettings.secretPrefix, []byte("broken"), []byte("broken")),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := fake.NewSimpleClientset(legacySecret(), tt.existing)
			logs := captureLog(t)
			p := startTestProvider(t, client, &fakeClock{now: time.Now()}, tt.cfg)
			if err := p.reconcile(context.Background()); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "bootstrap key", func() bool { _, err := p.signingKey(); return err == nil })
			k, _ := p.signingKey()
			if k.keyID == legacy.private.keyID {
				t.Fatal("legacy key must not be imported when managed keys already exist")
			}
			if !strings.Contains(logs.String(), "Not importing the legacy key pair") {
				t.Fatalf("expected a warning, got:\n%s", logs.String())
			}
		})
	}
}

// cert-manager stores a certificate (not a bare public key) in tls.crt.
func TestKubernetesKeyProviderImportsCertManagerSecret(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, rsaKeySize)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "AWS AUTH JWT"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	legacy, err := getKeyMaterialFromKeys(keyPEM, certPEM)
	if err != nil {
		t.Fatalf("cert-manager style key pair must be accepted: %s", err)
	}

	client := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "issuer-certificate", Namespace: testNamespace},
		Type:       corev1.SecretTypeTLS,
		Data:       map[string][]byte{"tls.key": keyPEM, "tls.crt": certPEM, "ca.crt": certPEM},
	})
	cfg := testRotationSettings
	cfg.importSecret = "issuer-certificate"

	ctx := context.Background()
	p := startTestProvider(t, client, &fakeClock{now: time.Now()}, cfg)
	if err := p.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "imported key", func() bool { return p.ready() == nil })
	if k, _ := p.signingKey(); k.keyID != legacy.private.keyID {
		t.Fatal("imported cert-manager key must keep its key id")
	}
}

func TestKubernetesKeyProviderImportFailsOnInvalidSecret(t *testing.T) {
	client := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "issuer-certificate", Namespace: testNamespace},
		Data:       map[string][]byte{"tls.key": []byte("garbage"), "tls.crt": []byte("garbage")},
	})
	cfg := testRotationSettings
	cfg.importSecret = "issuer-certificate"

	p := startTestProvider(t, client, &fakeClock{now: time.Now()}, cfg)
	err := p.reconcile(context.Background())
	if err == nil || !strings.Contains(err.Error(), "import secret") {
		t.Fatalf("expected an import error instead of silently generating a different key, got %v", err)
	}
	if n := len(listKeySecrets(t, client)); n != 0 {
		t.Fatalf("expected no key to be created, got %d", n)
	}
}

// An instance whose cache could not be confirmed for too long must not sign tokens
// (another instance may already sign with a key it does not know). It keeps serving the
// JWKS for longer, but must not be ready once its JWKS may lack the current signing key.
func TestKubernetesKeyProviderStaleCacheStopsSigning(t *testing.T) {
	ctx := context.Background()
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	client := fake.NewSimpleClientset()
	p := startTestProvider(t, client, clock, testRotationSettings)
	if err := p.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "bootstrap key", func() bool { return p.ready() == nil })

	// still within the tolerated staleness
	clock.Advance(p.maxStaleness())
	if _, err := p.signingKey(); err != nil {
		t.Fatalf("must still sign within max staleness: %s", err)
	}

	// stale by more than prePublish/4: no signing, but still serving the JWKS
	clock.Advance(time.Second)
	if _, err := p.signingKey(); err == nil {
		t.Fatal("must not sign with a stale key cache")
	}
	if err := p.ready(); err != nil {
		t.Fatalf("must stay ready while stale by at most prePublish/2: %s", err)
	}
	if err := p.reconcile(ctx); err == nil {
		t.Fatal("must not create or delete keys based on a stale key cache")
	}
	if len(p.verificationKeys()) != 1 {
		t.Fatal("JWKS keeps serving the known keys")
	}

	clock.Advance(p.maxReadyStaleness() - p.maxStaleness() - time.Second)
	if err := p.ready(); err != nil {
		t.Fatalf("must be ready at exactly prePublish/2: %s", err)
	}
	clock.Advance(time.Second)
	if err := p.ready(); err == nil {
		t.Fatal("must not be ready when stale by more than prePublish/2")
	}
	if _, err := p.signingKey(); err == nil {
		t.Fatal("must not sign with a stale key cache")
	}

	// recovers once the cache is confirmed again
	confirmFresh(t, p)
	if _, err := p.signingKey(); err != nil {
		t.Fatalf("expected to sign again after confirmation: %s", err)
	}
	if err := p.ready(); err != nil {
		t.Fatalf("expected to be ready again after confirmation: %s", err)
	}
}

// Simulates a broken watch: the API server has a key the informer never delivered.
func TestCheckFreshnessDetectsMissedKey(t *testing.T) {
	ctx := context.Background()
	client := fake.NewSimpleClientset()
	p := newKubernetesKeyProvider(client, testRotationSettings, testTokenTTL) // informer not started

	if err := p.checkFreshness(ctx); err != nil {
		t.Fatalf("empty cache and empty API server must match: %s", err)
	}
	confirmed := p.lastConfirmed.Load()

	private, public, _ := generateKeyPair(algRS256)
	secret := newKeySecret(testRotationSettings.secretPrefix, time.Now(), time.Now().Add(time.Hour), testTokenTTL, private, public)
	if _, err := client.CoreV1().Secrets(testNamespace).Create(ctx, secret, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := p.checkFreshness(ctx); err == nil {
		t.Fatal("expected the missed key to be detected")
	}
	if p.lastConfirmed.Load() != confirmed {
		t.Fatal("a failed check must not refresh the confirmation time")
	}
}

func TestKeyRotationSettingsValidate(t *testing.T) {
	valid := testRotationSettings
	if err := valid.validate(); err != nil {
		t.Fatalf("expected valid settings: %s", err)
	}

	tooShort := testRotationSettings
	tooShort.prePublish = minPrePublish - time.Second
	if err := tooShort.validate(); err == nil {
		t.Fatal("expected pre-publish below the minimum to be rejected")
	}

	tooLong := testRotationSettings
	tooLong.prePublish = tooLong.interval
	if err := tooLong.validate(); err == nil {
		t.Fatal("expected pre-publish >= interval to be rejected")
	}
}

// Readiness means "can serve a correct JWKS", signing additionally requires the token
// lifetime to be recorded on the key.
func TestKubernetesKeyProviderReadyWithoutRecordedTTL(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	private, public, err := generateKeyPair(algRS256)
	if err != nil {
		t.Fatal(err)
	}
	secret := newKeySecret(testRotationSettings.secretPrefix, clock.now, clock.now, 0, private, public)
	delete(secret.Annotations, keySecretAnnotationTokenTTL)
	secret.Namespace = testNamespace
	client := fake.NewSimpleClientset(secret)

	p := startTestProvider(t, client, clock, testRotationSettings)
	waitFor(t, "key in ring", func() bool { return len(p.verificationKeys()) == 1 })
	if err := p.ready(); err != nil {
		t.Fatalf("expected ready without a recorded token lifetime: %s", err)
	}
	if _, err := p.signingKey(); err == nil {
		t.Fatal("must not sign before the token lifetime is recorded")
	}
}

func TestKubernetesKeyProviderNotReadyWithEmptyRing(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	p := startTestProvider(t, fake.NewSimpleClientset(), clock, testRotationSettings)
	if err := p.ready(); err == nil {
		t.Fatal("must not be ready without any key, even with a fresh cache")
	}

	// before the informer ever synced, the cache counts as unconfirmed
	unstarted := newKubernetesKeyProvider(fake.NewSimpleClientset(), testRotationSettings, testTokenTTL)
	unstarted.ring.Store(&keyRing{testKey(t, "k1", clock.now)})
	if err := unstarted.ready(); err == nil {
		t.Fatal("must not be ready before the key cache was confirmed")
	}
}

func TestKubernetesKeyProviderIgnoresInvalidSecrets(t *testing.T) {
	invalid := newKeySecret(testRotationSettings.secretPrefix, time.Now(), time.Now(), testTokenTTL, []byte("nope"), []byte("nope"))
	invalid.Namespace = testNamespace
	client := fake.NewSimpleClientset(invalid)
	clock := &fakeClock{now: time.Now()}
	p := startTestProvider(t, client, clock, testRotationSettings)
	p.rebuild()

	if n := len(p.verificationKeys()); n != 0 {
		t.Fatalf("invalid secret must be ignored, got %d keys", n)
	}
}

// runningProvider is a provider whose Run (informer and leader election) is running.
type runningProvider struct {
	*kubernetesKeyProvider
	cancel context.CancelFunc
	done   chan struct{}
}

// runTestProvider starts Run for the given identity. Run is stopped and joined when
// the test ends, so no goroutine outlives it.
func runTestProvider(t *testing.T, client *fake.Clientset, now func() time.Time, identity string) *runningProvider {
	t.Helper()
	cfg := testRotationSettings
	cfg.identity = identity
	p := newKubernetesKeyProvider(client, cfg, testTokenTTL)
	p.now = now
	p.timings = leaderElectionTimings{leaseDuration: 2 * time.Second, renewDeadline: time.Second, retryPeriod: 100 * time.Millisecond}

	ctx, cancel := context.WithCancel(context.Background())
	r := &runningProvider{kubernetesKeyProvider: p, cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(r.done)
		if err := p.Run(ctx); err != nil && ctx.Err() == nil {
			t.Errorf("Run of %s failed: %s", identity, err)
		}
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-r.done:
		case <-time.After(10 * time.Second):
			t.Errorf("Run of %s did not return after cancel", identity)
		}
	})
	return r
}

func leaseHolder(t *testing.T, client *fake.Clientset) string {
	t.Helper()
	lease, err := client.CoordinationV1().Leases(testNamespace).Get(context.Background(), testRotationSettings.leaseName, metav1.GetOptions{})
	if err != nil || lease.Spec.HolderIdentity == nil {
		return ""
	}
	return *lease.Spec.HolderIdentity
}

// The leader loses the lease while it reconciles (its context is cancelled after it
// created the next key and before it deleted the retired one). The other instance
// takes over: no key it still needs is deleted, no duplicate key is created, and both
// instances agree on exactly one signing key.
func TestKubernetesKeyProviderLeaseLossDuringReconcile(t *testing.T) {
	cfg := testRotationSettings
	// rotation is due at t0: k1 has been active for interval - prePublish
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	k1Active := t0.Add(-(cfg.interval - cfg.prePublish))
	k0Active := k1Active.Add(-cfg.interval)
	// k0 may be deleted from t0 on (but not before), because of its recorded lifetime
	k0TTL := t0.Sub(k1Active) - cfg.retentionGrace

	seed := func(activeAt time.Time, ttl time.Duration) *corev1.Secret {
		private, public, err := generateKeyPair(algRS256)
		if err != nil {
			t.Fatal(err)
		}
		s := newKeySecret(cfg.secretPrefix, activeAt, activeAt, ttl, private, public)
		s.Namespace = testNamespace
		return s
	}
	k0, k1 := seed(k0Active, k0TTL), seed(k1Active, testTokenTTL)
	client := fake.NewSimpleClientset(k0, k1)

	clock := &fakeClock{now: t0.Add(-time.Minute)}
	providers := map[string]*runningProvider{}
	var providersMu sync.Mutex
	var lostLease sync.Once
	var lostBy string
	// The first key created by a leader makes it lose the lease: its context is
	// cancelled while reconcile continues with the deletion, like a request that was
	// already sent when the lease was lost.
	client.PrependReactor("create", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		lostLease.Do(func() {
			obj, err := client.Tracker().Get(coordinationv1.SchemeGroupVersion.WithResource("leases"), testNamespace, cfg.leaseName)
			if err != nil {
				t.Errorf("no lease while creating a key: %s", err)
				return
			}
			providersMu.Lock()
			defer providersMu.Unlock()
			lostBy = *obj.(*coordinationv1.Lease).Spec.HolderIdentity
			providers[lostBy].cancel()
		})
		return false, nil, nil
	})

	providersMu.Lock()
	for _, id := range []string{"pod-a", "pod-b"} {
		providers[id] = runTestProvider(t, client, clock.Now, id)
	}
	providersMu.Unlock()
	waitFor(t, "a leader and both instances signing with k1", func() bool {
		for _, p := range providers {
			if k, err := p.signingKey(); err != nil || k.keyID != (*p.ring.Load())[1].material.private.keyID {
				return false
			}
		}
		return leaseHolder(t, client) != ""
	})
	if n := len(listKeySecrets(t, client)); n != 2 {
		t.Fatalf("nothing must change before rotation is due, got %d secrets", n)
	}

	// rotation becomes due; wake up the leader
	clock.Advance(time.Minute)
	for _, p := range providers {
		select {
		case p.reconcileCh <- struct{}{}:
		default:
		}
	}

	waitFor(t, "the leader to lose the lease", func() bool {
		providersMu.Lock()
		defer providersMu.Unlock()
		return lostBy != ""
	})
	old := providers[lostBy]
	select {
	case <-old.done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run of the old leader did not return")
	}
	var successor *runningProvider
	for id, p := range providers {
		if id != lostBy {
			successor = p
		}
	}
	waitFor(t, "the other instance to take over the lease", func() bool { return leaseHolder(t, client) == successor.cfg.identity })
	// reconcile is serialized, so this also waits for the reconcile the new leader started
	if err := successor.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // let any further triggered reconcile run

	secrets := listKeySecrets(t, client)
	names := map[string]bool{}
	for _, s := range secrets {
		names[s.Name] = true
	}
	if len(secrets) != 2 || !names[k1.Name] || names[k0.Name] {
		t.Fatalf("expected k1 and exactly one new key, k0 deleted, got %v", names)
	}
	var creates, deletes []string
	for _, a := range client.Actions() {
		if a.GetResource().Resource != "secrets" {
			continue
		}
		switch a := a.(type) {
		case k8stesting.CreateAction:
			creates = append(creates, a.GetObject().(*corev1.Secret).Name)
		case k8stesting.DeleteAction:
			deletes = append(deletes, a.GetName())
		}
	}
	if len(creates) != 1 {
		t.Fatalf("expected exactly one key to be created, got %v", creates)
	}
	for _, name := range deletes {
		if name != k0.Name {
			t.Fatalf("wrong key deleted: %s (deletes %v)", name, deletes)
		}
	}

	// both instances still sign with k1 and publish k1 and the pending key
	waitFor(t, "successor sees the final key set", func() bool { return len(successor.verificationKeys()) == 2 })
	key, err := successor.signingKey()
	if err != nil {
		t.Fatal(err)
	}
	k1Material, _ := parseKeySecret(k1)
	if key.keyID != k1Material.material.private.keyID {
		t.Fatal("the pending key must not sign yet, k1 is still the only signing key")
	}
}

func TestKubernetesKeyProviderRunWithLeaderElection(t *testing.T) {
	client := fake.NewSimpleClientset()
	a := runTestProvider(t, client, time.Now, "pod-a")
	b := runTestProvider(t, client, time.Now, "pod-b")

	waitFor(t, "both instances to sign with the bootstrap key", func() bool {
		_, errA := a.signingKey()
		_, errB := b.signingKey()
		return errA == nil && errB == nil
	})
	ka, _ := a.signingKey()
	kb, _ := b.signingKey()
	if ka.keyID != kb.keyID {
		t.Fatal("all instances must sign with the same key")
	}
	if n := len(listKeySecrets(t, client)); n != 1 {
		t.Fatalf("expected exactly one bootstrap key, got %d", n)
	}

	// JWKS endpoint serves the key from the informer
	w := httptest.NewRecorder()
	(&wellKnownHandler{keys: b}).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
	var jwks struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(w.Body).Decode(&jwks); err != nil {
		t.Fatal(err)
	}
	if len(jwks.Keys) != 1 || jwks.Keys[0].Kid != ka.keyID {
		t.Fatalf("unexpected jwks: %+v", jwks)
	}
}

// A new leader must plan from the confirmed keys even if the informer's event handler
// hasn't rebuilt the ring yet: the store is updated before handlers run.
func TestAwaitFreshCacheRebuildsRing(t *testing.T) {
	ctx := context.Background()
	private, public, err := generateKeyPair(algRS256)
	if err != nil {
		t.Fatal(err)
	}
	secret := newKeySecret(testRotationSettings.secretPrefix, time.Now(), time.Now(), testTokenTTL, private, public)
	secret.Namespace = testNamespace
	client := fake.NewSimpleClientset(secret)
	p := newKubernetesKeyProvider(client, testRotationSettings, testTokenTTL) // informer not started

	// the key is in the store, but no event handler ran
	if err := p.factory.Core().V1().Secrets().Informer().GetIndexer().Add(secret); err != nil {
		t.Fatal(err)
	}
	if n := len(p.planningRing()); n != 0 {
		t.Fatalf("precondition: ring has %d keys, want 0", n)
	}

	if !p.awaitFreshCache(ctx) {
		t.Fatal("awaitFreshCache returned false")
	}
	if n := len(p.planningRing()); n != 1 {
		t.Fatalf("ring has %d keys after the cache was confirmed, want 1", n)
	}
}

// A key secret written by 1.0.x (RSA-2048, PKCS#1, no algorithm stored) keeps working.
func TestParseKeySecretLegacyRSA2048(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	private := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	public := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	now := time.Now()
	parsed, err := parseKeySecret(newKeySecret("aws-auth-jwt", now, now, time.Hour, private, public))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.material.private.algorithm != algRS256 || parsed.material.public.algorithm != algRS256 {
		t.Errorf("algorithm = %q, want RS256", parsed.material.public.algorithm)
	}
}

// Rotation generates keys of the configured algorithm, next to an existing RSA key.
func TestReconcileGeneratesConfiguredAlgorithm(t *testing.T) {
	ctx := context.Background()
	cfg := testRotationSettings
	cfg.algorithm = algES256
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	private, public, err := generateKeyPair(algRS256)
	if err != nil {
		t.Fatal(err)
	}
	existing := newKeySecret(cfg.secretPrefix, clock.now, clock.now, testTokenTTL, private, public)
	existing.Namespace = testNamespace
	client := fake.NewSimpleClientset(existing)
	p := startTestProvider(t, client, clock, cfg)

	advance(t, p, clock, cfg.interval-cfg.prePublish)
	if err := p.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "pre-published key", func() bool { return len(p.verificationKeys()) == 2 })
	algorithms := map[string]bool{}
	for _, k := range p.verificationKeys() {
		algorithms[k.algorithm] = true
	}
	if !algorithms[algRS256] || !algorithms[algES256] {
		t.Fatalf("expected the RSA key and a new ES256 key, got %v", algorithms)
	}
	if current, _ := p.signingKey(); current.algorithm != algRS256 {
		t.Fatalf("the pre-published ES256 key must not sign yet, got %s", current.algorithm)
	}
}
