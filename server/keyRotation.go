package main

// Kubernetes based signing key rotation.
//
// Signing keys are stored as Kubernetes secrets (one secret per key). Every
// instance watches these secrets with an informer and keeps an in-memory key
// ring, which is used to sign tokens and to serve the JWKS endpoint. Nothing is
// mounted into the pod.
//
// One instance, elected via a coordination.k8s.io Lease, manages the lifecycle:
//
//   - bootstrap: if no key exists, a key is created that is active immediately.
//   - rotation:  a new key is created `prePublish` before the current key has been
//     active for `interval`. It is published in the JWKS right away but only used
//     for signing once its `active-at` time is reached, so JWKS consumers that
//     cache the key set learn about it before the first token is signed with it.
//   - cleanup:   a key is deleted once its successor has been active for longer than
//     the token lifetime plus `retentionGrace`, i.e. when no valid token signed with
//     it can exist anymore.
//
// Activation is purely time based, so all instances switch to a new signing key
// at the same moment without further coordination.

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	log "github.com/sirupsen/logrus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
	"k8s.io/client-go/util/retry"
)

const (
	keySecretLabelManagedBy     = "app.kubernetes.io/managed-by"
	keySecretManagedByValue     = "aws-auth-jwt"
	keySecretLabelKeySet        = "aws-auth-jwt.woehrl01.github.io/key-set"
	keySecretAnnotationCreated  = "aws-auth-jwt.woehrl01.github.io/created-at"
	keySecretAnnotationActiveAt = "aws-auth-jwt.woehrl01.github.io/active-at"
	keySecretAnnotationTokenTTL = "aws-auth-jwt.woehrl01.github.io/max-token-ttl"
	// set on the leader election Lease once the legacy key pair has been imported,
	// so it is never imported again, even after all managed key secrets are gone
	leaseAnnotationLegacyImported = "aws-auth-jwt.woehrl01.github.io/legacy-key-imported"
	keySecretDataPrivateKey       = "private.pem"
	keySecretDataPublicKey        = "public.pem"

	reconcileInterval      = 1 * time.Minute
	informerResync         = 10 * time.Minute
	freshnessCheckInterval = 1 * time.Minute
)

var (
	signingKeysGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "aws_auth_jwt_signing_keys",
		Help: "The number of signing keys currently published in the JWKS",
	})
	keysCreatedTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "aws_auth_jwt_signing_keys_created_total",
		Help: "The total number of signing keys created by this instance",
	})
	keysDeletedTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "aws_auth_jwt_signing_keys_deleted_total",
		Help: "The total number of retired signing keys deleted by this instance",
	})
	keyCacheAgeGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "aws_auth_jwt_signing_keys_cache_age_seconds",
		Help: "Seconds since the signing key cache was last confirmed against the API server",
	})
	isLeaderGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "aws_auth_jwt_key_rotation_leader",
		Help: "1 if this instance is currently responsible for creating and deleting signing keys",
	})
)

// managedKey is a signing key loaded from a Kubernetes secret.
type managedKey struct {
	name            string
	resourceVersion string
	createdAt       time.Time
	activeAt        time.Time
	// maxTokenTTL is the longest token lifetime any instance used while signing with
	// this key. It only ever grows, so shortening TOKEN_EXPIRATION_DURATION never
	// deletes a key that longer-lived tokens issued earlier still depend on.
	maxTokenTTL time.Duration
	material    *keyMaterial
}

// keyRing is a list of keys sorted by activation time (oldest first).
type keyRing []*managedKey

func newKeyRing(keys []*managedKey) keyRing {
	ring := make(keyRing, len(keys))
	copy(ring, keys)
	sort.Slice(ring, func(i, j int) bool {
		if ring[i].activeAt.Equal(ring[j].activeAt) {
			return ring[i].name < ring[j].name
		}
		return ring[i].activeAt.Before(ring[j].activeAt)
	})
	return ring
}

// current returns the key that must be used for signing at the given time: the
// most recently activated key. If no key is active yet (should only happen if
// the clocks are badly skewed) the key that will be activated next is used.
func (r keyRing) current(now time.Time) *managedKey {
	for i := len(r) - 1; i >= 0; i-- {
		if !r[i].activeAt.After(now) {
			return r[i]
		}
	}
	if len(r) > 0 {
		return r[0]
	}
	return nil
}

type rotationPlan struct {
	create         bool
	createActiveAt time.Time
	delete         []string
}

// planRotation decides which keys have to be created and deleted at the given time.
func planRotation(ring keyRing, now time.Time, cfg keyRotationSettings, tokenTTL time.Duration) rotationPlan {
	plan := rotationPlan{}

	if len(ring) == 0 {
		// Bootstrap: nobody can hold a token yet, so the key may be used right away.
		plan.create = true
		plan.createActiveAt = now
		return plan
	}

	newest := ring[len(ring)-1]
	if !now.Before(newest.activeAt.Add(cfg.interval - cfg.prePublish)) {
		plan.create = true
		plan.createActiveAt = now.Add(cfg.prePublish)
	}

	for i := 0; i < len(ring)-1; i++ {
		successor := ring[i+1]
		if successor.activeAt.After(now) {
			break
		}
		// ring[i] stopped signing at successor.activeAt; the last token signed with it
		// expires at most the longest token lifetime used with it later.
		retention := max(tokenTTL, ring[i].maxTokenTTL) + cfg.retentionGrace
		if !now.Before(successor.activeAt.Add(retention)) {
			plan.delete = append(plan.delete, ring[i].name)
		}
	}
	return plan
}

func keySecretSelector(prefix string) labels.Selector {
	return labels.SelectorFromSet(labels.Set{
		keySecretLabelManagedBy: keySecretManagedByValue,
		keySecretLabelKeySet:    prefix,
	})
}

// newKeySecret wraps a key pair into a managed key secret.
func newKeySecret(prefix string, createdAt, activeAt time.Time, tokenTTL time.Duration, private, public []byte) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			// The name is derived from the activation time: if two instances ever try
			// to create the same key concurrently only one of them succeeds.
			Name: fmt.Sprintf("%s-signing-key-%d", prefix, activeAt.Unix()),
			Labels: map[string]string{
				keySecretLabelManagedBy: keySecretManagedByValue,
				keySecretLabelKeySet:    prefix,
			},
			Annotations: map[string]string{
				keySecretAnnotationCreated:  createdAt.UTC().Format(time.RFC3339),
				keySecretAnnotationActiveAt: activeAt.UTC().Format(time.RFC3339),
				keySecretAnnotationTokenTTL: tokenTTL.String(),
			},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			keySecretDataPrivateKey: private,
			keySecretDataPublicKey:  public,
		},
	}
}

func parseKeySecret(secret *corev1.Secret) (*managedKey, error) {
	activeAt, err := time.Parse(time.RFC3339, secret.Annotations[keySecretAnnotationActiveAt])
	if err != nil {
		return nil, fmt.Errorf("invalid %s annotation: %w", keySecretAnnotationActiveAt, err)
	}
	createdAt, err := time.Parse(time.RFC3339, secret.Annotations[keySecretAnnotationCreated])
	if err != nil {
		createdAt = secret.CreationTimestamp.Time
	}
	material, err := getKeyMaterialFromKeys(secret.Data[keySecretDataPrivateKey], secret.Data[keySecretDataPublicKey])
	if err != nil {
		return nil, err
	}
	// a missing or invalid annotation falls back to the configured token lifetime
	maxTokenTTL, _ := time.ParseDuration(secret.Annotations[keySecretAnnotationTokenTTL])
	return &managedKey{
		name:            secret.Name,
		resourceVersion: secret.ResourceVersion,
		createdAt:       createdAt,
		activeAt:        activeAt,
		maxTokenTTL:     maxTokenTTL,
		material:        material,
	}, nil
}

// leaderElectionTimings configures the lease based leader election.
type leaderElectionTimings struct {
	leaseDuration time.Duration
	renewDeadline time.Duration
	retryPeriod   time.Duration
}

var defaultLeaderElectionTimings = leaderElectionTimings{
	leaseDuration: 30 * time.Second,
	renewDeadline: 20 * time.Second,
	retryPeriod:   5 * time.Second,
}

// kubernetesKeyProvider is a keyProvider backed by Kubernetes secrets.
type kubernetesKeyProvider struct {
	client   kubernetes.Interface
	cfg      keyRotationSettings
	tokenTTL time.Duration
	timings  leaderElectionTimings
	now      func() time.Time

	factory informers.SharedInformerFactory
	lister  corelisters.SecretNamespaceLister
	synced  cache.InformerSynced

	ring        atomic.Pointer[keyRing]
	reconcileCh chan struct{}
	reconcileMu sync.Mutex
	// recordCh triggers recordTokenTTL when the key set changes
	recordCh chan struct{}

	// lastConfirmed is the time (unix nanos) at which the informer cache was last
	// confirmed to match the API server. See checkFreshness.
	lastConfirmed atomic.Int64

	mu sync.Mutex
	// parsed caches parsed secrets by name so keys are only parsed when the secret changes.
	parsed map[string]*managedKey
	// created holds keys this instance created which are not yet visible in the informer
	// cache. They are taken into account while planning to avoid creating duplicates.
	created map[string]*managedKey
}

func newKubernetesKeyProvider(client kubernetes.Interface, cfg keyRotationSettings, tokenTTL time.Duration) *kubernetesKeyProvider {
	selector := keySecretSelector(cfg.secretPrefix).String()
	factory := informers.NewSharedInformerFactoryWithOptions(client, informerResync,
		informers.WithNamespace(cfg.namespace),
		informers.WithTweakListOptions(func(o *metav1.ListOptions) {
			o.LabelSelector = selector
		}),
	)
	secrets := factory.Core().V1().Secrets()

	p := &kubernetesKeyProvider{
		client:      client,
		cfg:         cfg,
		tokenTTL:    tokenTTL,
		timings:     defaultLeaderElectionTimings,
		now:         time.Now,
		factory:     factory,
		lister:      secrets.Lister().Secrets(cfg.namespace),
		synced:      secrets.Informer().HasSynced,
		reconcileCh: make(chan struct{}, 1),
		recordCh:    make(chan struct{}, 1),
		parsed:      map[string]*managedKey{},
		created:     map[string]*managedKey{},
	}
	empty := keyRing{}
	p.ring.Store(&empty)

	secrets.Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(interface{}) { p.onChange() },
		UpdateFunc: func(interface{}, interface{}) { p.onChange() },
		DeleteFunc: func(interface{}) { p.onChange() },
	})
	return p
}

func (p *kubernetesKeyProvider) signingKey() (*keyMaterialPrivate, error) {
	if err := p.stale(); err != nil {
		return nil, err
	}
	key := (*p.ring.Load()).current(p.now())
	if key == nil {
		return nil, fmt.Errorf("no signing key available yet")
	}
	// Cleanup retains a key only for its recorded token lifetime. Never issue tokens
	// that could outlive it; recordTokenTTL raises it as soon as the key appears.
	if key.maxTokenTTL < p.tokenTTL {
		return nil, fmt.Errorf("token lifetime %s not yet recorded on signing key %s (recorded %s)", p.tokenTTL, key.name, key.maxTokenTTL)
	}
	return &key.material.private, nil
}

func (p *kubernetesKeyProvider) verificationKeys() []*keyMaterialPublic {
	ring := *p.ring.Load()
	keys := make([]*keyMaterialPublic, 0, len(ring))
	// newest first, so consumers that only look at the first key pick the latest one
	for i := len(ring) - 1; i >= 0; i-- {
		keys = append(keys, &ring[i].material.public)
	}
	return keys
}

// ready reports whether this instance can serve a correct JWKS: it knows at least
// one key and the key set was confirmed against the API server within
// maxReadyStaleness.
//
// Readiness deliberately does not require that this instance can sign: the JWKS
// endpoint is served by the same pods, so taking all of them out of the Service
// while e.g. the token lifetime is not yet recorded (or the control plane is briefly
// unreachable) would take the JWKS offline for every relying party. Logins fail with
// 503 in that case instead, see signingKey.
func (p *kubernetesKeyProvider) ready() error {
	if len(*p.ring.Load()) == 0 {
		return fmt.Errorf("no signing key known yet")
	}
	age := p.cacheAge()
	if age > p.maxReadyStaleness() {
		return fmt.Errorf("signing key cache not confirmed against the API server for %s (max %s)", age.Round(time.Second), p.maxReadyStaleness())
	}
	return nil
}

// maxStaleness is how long the key cache may go without being confirmed against the
// API server before this instance stops signing.
//
// A new key is published prePublish before it is activated. An instance that is
// confirmed fresh within maxStaleness (< prePublish) therefore always knows a key
// before any instance signs with it, so it never signs with a key others already
// removed or that is missing from the JWKS of other ready instances.
// It is a fraction of prePublish rather than a short timeout, so that a brief control
// plane outage (during which no keys can change anyway) does not take down logins.
func (p *kubernetesKeyProvider) maxStaleness() time.Duration {
	return p.cfg.prePublish / 4
}

// maxReadyStaleness is how long the key cache may go unconfirmed before this
// instance reports not ready. It is larger than maxStaleness, so an instance keeps
// serving the JWKS for a while after it stopped signing, but still < prePublish, so
// a ready instance always publishes a key before any instance signs with it.
func (p *kubernetesKeyProvider) maxReadyStaleness() time.Duration {
	return p.cfg.prePublish / 2
}

// stale returns an error if the key cache has not been confirmed recently enough to sign.
func (p *kubernetesKeyProvider) stale() error {
	age := p.cacheAge()
	if age > p.maxStaleness() {
		return fmt.Errorf("signing key cache not confirmed against the API server for %s (max %s)", age.Round(time.Second), p.maxStaleness())
	}
	return nil
}

func (p *kubernetesKeyProvider) cacheAge() time.Duration {
	return p.now().Sub(time.Unix(0, p.lastConfirmed.Load()))
}

// checkFreshness lists the key secrets directly from the API server and compares them
// with the informer cache. If they match, the cache is confirmed to be current.
// A broken watch is otherwise indistinguishable from a quiet one.
func (p *kubernetesKeyProvider) checkFreshness(ctx context.Context) error {
	now := p.now()
	selector := keySecretSelector(p.cfg.secretPrefix)
	live, err := p.client.CoreV1().Secrets(p.cfg.namespace).List(ctx, metav1.ListOptions{LabelSelector: selector.String()})
	if err != nil {
		return fmt.Errorf("could not list signing key secrets: %w", err)
	}
	cached, err := p.lister.List(selector)
	if err != nil {
		return err
	}

	want := make(map[string]string, len(live.Items))
	for _, s := range live.Items {
		want[s.Name] = s.ResourceVersion
	}
	got := make(map[string]string, len(cached))
	for _, s := range cached {
		got[s.Name] = s.ResourceVersion
	}
	if len(want) != len(got) {
		return fmt.Errorf("informer cache has %d signing key secrets, API server has %d", len(got), len(want))
	}
	for name, rv := range want {
		if got[name] != rv {
			return fmt.Errorf("informer cache is out of date for signing key secret %s", name)
		}
	}

	p.lastConfirmed.Store(now.UnixNano())
	return nil
}

// recordTokenTTL raises the max-token-ttl annotation of the current and all pending
// signing keys if this instance issues tokens with a longer lifetime than recorded.
// Every instance does this (not only the leader), so instances with a different
// configuration, e.g. during a rollout, are accounted for. Pending keys are recorded
// as soon as they appear, so the bound is in place long before they start signing.
//
// The value can never decrease: it is compared against the annotation of the exact
// secret version that is updated, and the update is guarded by its resource version.
func (p *kubernetesKeyProvider) recordTokenTTL(ctx context.Context) error {
	ring := *p.ring.Load()
	current := ring.current(p.now())
	var errs []error
	for i := len(ring) - 1; i >= 0; i-- {
		if err := p.recordTokenTTLOn(ctx, ring[i]); err != nil {
			errs = append(errs, err)
		}
		if ring[i] == current {
			break // older keys no longer sign
		}
	}
	return errors.Join(errs...)
}

func (p *kubernetesKeyProvider) recordTokenTTLOn(ctx context.Context, key *managedKey) error {
	if key.maxTokenTTL >= p.tokenTTL {
		return nil
	}
	secret, err := p.lister.Get(key.name)
	if err != nil {
		return err
	}
	// the cache may already be newer than the parsed ring, e.g. if another instance
	// recorded a longer lifetime in the meantime
	if recorded, _ := time.ParseDuration(secret.Annotations[keySecretAnnotationTokenTTL]); recorded >= p.tokenTTL {
		return nil
	}
	updated := secret.DeepCopy()
	if updated.Annotations == nil {
		updated.Annotations = map[string]string{}
	}
	updated.Annotations[keySecretAnnotationTokenTTL] = p.tokenTTL.String()
	if _, err := p.client.CoreV1().Secrets(p.cfg.namespace).Update(ctx, updated, metav1.UpdateOptions{}); err != nil {
		return fmt.Errorf("could not record token lifetime on signing key %s: %w", key.name, err)
	}
	log.Infof("Recorded token lifetime %s on signing key %s", p.tokenTTL, key.name)
	return nil
}

// maintain periodically confirms the informer cache against the API server and
// records the token lifetime used with the current and pending signing keys.
func (p *kubernetesKeyProvider) maintain(ctx context.Context) {
	ticker := time.NewTicker(freshnessCheckInterval)
	defer ticker.Stop()
	for {
		if err := p.recordTokenTTL(ctx); err != nil {
			log.Warn(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-p.recordCh:
			continue
		case <-ticker.C:
		}
		err := p.checkFreshness(ctx)
		keyCacheAgeGauge.Set(p.cacheAge().Seconds())
		if err == nil {
			continue
		}
		if readyErr := p.ready(); readyErr != nil {
			log.Errorf("%s, not signing tokens and reporting not ready: %s", readyErr, err)
		} else if staleErr := p.stale(); staleErr != nil {
			log.Errorf("%s, not signing tokens: %s", staleErr, err)
		} else {
			log.Warnf("Could not confirm signing key cache: %s", err)
		}
	}
}

// Run starts the informer and the leader election. It blocks until ctx is cancelled,
// the lease is released and all goroutines it started have returned.
func (p *kubernetesKeyProvider) Run(ctx context.Context) error {
	p.factory.Start(ctx.Done())
	defer p.factory.Shutdown()
	if !cache.WaitForCacheSync(ctx.Done(), p.synced) {
		return fmt.Errorf("failed to sync signing key secrets informer")
	}
	p.rebuild()
	// the initial sync is a fresh list from the API server
	p.lastConfirmed.Store(p.now().UnixNano())

	// The elector runs OnStartedLeading in a goroutine it does not wait for, so track
	// it here. Once stopped is set no new goroutine is added, so Wait cannot miss one.
	var wg sync.WaitGroup
	var wgMu sync.Mutex
	stopped := false
	defer func() {
		wgMu.Lock()
		stopped = true
		wgMu.Unlock()
		wg.Wait()
	}()
	lead := func(ctx context.Context) {
		wgMu.Lock()
		if stopped {
			wgMu.Unlock()
			return
		}
		wg.Add(1)
		wgMu.Unlock()
		defer wg.Done()
		p.lead(ctx)
	}

	lock := &resourcelock.LeaseLock{
		LeaseMeta:  metav1.ObjectMeta{Name: p.cfg.leaseName, Namespace: p.cfg.namespace},
		Client:     p.client.CoordinationV1(),
		LockConfig: resourcelock.ResourceLockConfig{Identity: p.cfg.identity},
	}
	elector, err := leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
		Lock:            lock,
		LeaseDuration:   p.timings.leaseDuration,
		RenewDeadline:   p.timings.renewDeadline,
		RetryPeriod:     p.timings.retryPeriod,
		ReleaseOnCancel: true,
		Name:            p.cfg.leaseName,
		Callbacks: leaderelection.LeaderCallbacks{
			OnStartedLeading: lead,
			OnStoppedLeading: func() {
				isLeaderGauge.Set(0)
				log.Info("Stopped managing signing keys")
			},
		},
	})
	if err != nil {
		return err
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		p.maintain(ctx)
	}()
	log.Infof("Watching signing key secrets in namespace %s with selector %s", p.cfg.namespace, keySecretSelector(p.cfg.secretPrefix))

	// Run returns when leadership is lost; keep competing until shutdown.
	for ctx.Err() == nil {
		elector.Run(ctx)
	}
	return nil
}

// lead runs while this instance holds the lease.
func (p *kubernetesKeyProvider) lead(ctx context.Context) {
	isLeaderGauge.Set(1)
	log.Infof("Instance %s is now managing signing keys", p.cfg.identity)

	if !p.awaitFreshCache(ctx) {
		return
	}

	ticker := time.NewTicker(reconcileInterval)
	defer ticker.Stop()
	for {
		if err := p.reconcile(ctx); err != nil {
			log.Errorf("Signing key reconciliation failed: %s", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-p.reconcileCh:
		}
	}
}

// reconcile creates and deletes key secrets according to the rotation plan.
func (p *kubernetesKeyProvider) reconcile(ctx context.Context) error {
	p.reconcileMu.Lock()
	defer p.reconcileMu.Unlock()

	// never plan based on an outdated view of the keys
	if err := p.stale(); err != nil {
		return err
	}

	now := p.now()
	plan := planRotation(p.planningRing(), now, p.cfg, p.tokenTTL)

	if plan.create {
		var private, public []byte
		var imported bool
		var err error
		if len(p.planningRing()) == 0 {
			private, public, imported, err = p.initialKeyPair(ctx)
		} else {
			private, public, err = generateKeyPair(p.cfg.algorithm)
		}
		if err != nil {
			return err
		}
		secret := newKeySecret(p.cfg.secretPrefix, now, plan.createActiveAt, p.tokenTTL, private, public)
		created, err := p.client.CoreV1().Secrets(p.cfg.namespace).Create(ctx, secret, metav1.CreateOptions{})
		switch {
		case apierrors.IsAlreadyExists(err):
			log.Infof("Signing key %s already exists", secret.Name)
		case err != nil:
			return fmt.Errorf("could not create signing key secret: %w", err)
		default:
			keysCreatedTotal.Inc()
			log.Infof("Created signing key %s, active at %s", created.Name, plan.createActiveAt.UTC().Format(time.RFC3339))
			if key, err := parseKeySecret(created); err == nil {
				p.mu.Lock()
				p.created[key.name] = key
				p.mu.Unlock()
			}
			if imported {
				p.recordLegacyImport(ctx, created.Name)
			}
		}
	}

	for _, name := range plan.delete {
		err := p.client.CoreV1().Secrets(p.cfg.namespace).Delete(ctx, name, metav1.DeleteOptions{})
		switch {
		case apierrors.IsNotFound(err):
		case err != nil:
			return fmt.Errorf("could not delete retired signing key %s: %w", name, err)
		default:
			keysDeletedTotal.Inc()
			log.Infof("Deleted retired signing key %s", name)
		}
	}

	p.rebuild()
	return nil
}

// initialKeyPair returns the key pair for the very first managed key.
//
// To migrate seamlessly from the former setup where a key pair was mounted into
// the pod, an existing key pair is imported verbatim (identical bytes result in an
// identical key id), so tokens issued before the upgrade stay valid and old and new
// instances sign with the same key during a rolling update. Sources, in order:
//  1. the secret configured via KEY_ROTATION_IMPORT_SECRET
//  2. the files configured via PRIVATE_KEY_FILE / PUBLIC_KEY_FILE
//
// The import only runs once: not if the Lease records an earlier import, and not if
// the namespace holds any managed key secret (of any key set). Otherwise importing
// again would bring back a key that was rotated out (e.g. after all managed keys were
// deleted, or for a second key set in the same namespace); a fresh key is generated
// instead.
//
// A configured import source must succeed: if it is missing, unreadable or invalid,
// an error is returned and the bootstrap retried, rather than silently persisting a
// different key that pre-upgrade tokens cannot be verified with. To start with a fresh
// key instead, remove the import configuration. A fresh key pair is only generated if
// no import source is configured at all.
//
// imported reports whether the returned key pair was imported.
func (p *kubernetesKeyProvider) initialKeyPair(ctx context.Context) (private, public []byte, imported bool, err error) {
	const hint = "remove the import configuration to start with a newly generated key instead"

	importFiles := p.cfg.importPrivateKeyFile != "" && p.cfg.importPublicKeyFile != ""
	if p.cfg.importSecret == "" && !importFiles {
		private, public, err = generateKeyPair(p.cfg.algorithm)
		return private, public, false, err
	}

	if previous, err := p.legacyImportRecord(ctx); err != nil {
		return nil, nil, false, err
	} else if previous != "" {
		log.Warnf("Not importing the legacy key pair: it was already imported as %s (recorded on Lease %s), generating a new key instead; remove the import configuration to silence this warning", previous, p.cfg.leaseName)
		private, public, err = generateKeyPair(p.cfg.algorithm)
		return private, public, false, err
	}

	existing, err := p.managedKeySecretNames(ctx)
	if err != nil {
		return nil, nil, false, err
	}
	if len(existing) > 0 {
		log.Warnf("Not importing the legacy key pair: namespace %s already contains managed signing key secrets (%v), generating a new key instead; remove the import configuration to silence this warning", p.cfg.namespace, existing)
		private, public, err = generateKeyPair(p.cfg.algorithm)
		return private, public, false, err
	}

	if name := p.cfg.importSecret; name != "" {
		secret, err := p.client.CoreV1().Secrets(p.cfg.namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, nil, false, fmt.Errorf("could not read import secret %s (%s): %w", name, hint, err)
		}
		private, public := secret.Data[p.cfg.importPrivateKey], secret.Data[p.cfg.importPublicKey]
		material, err := getKeyMaterialFromKeys(private, public)
		if err != nil {
			return nil, nil, false, fmt.Errorf("import secret %s (keys %s, %s) is invalid (%s): %w", name, p.cfg.importPrivateKey, p.cfg.importPublicKey, hint, err)
		}
		log.Infof("Importing existing key pair from secret %s as initial signing key, kid %s", name, material.public.keyID)
		warnIfWeakKey(material, "secret "+name)
		return private, public, true, nil
	}

	private, public, err = getPrivateKeysFromFile(p.cfg.importPrivateKeyFile, p.cfg.importPublicKeyFile)
	if err != nil {
		return nil, nil, false, fmt.Errorf("could not read key files for import (%s): %w", hint, err)
	}
	material, err := getKeyMaterialFromKeys(private, public)
	if err != nil {
		return nil, nil, false, fmt.Errorf("key files %s, %s are invalid (%s): %w", p.cfg.importPrivateKeyFile, p.cfg.importPublicKeyFile, hint, err)
	}
	log.Infof("Importing existing key pair from %s as initial signing key, kid %s", p.cfg.importPrivateKeyFile, material.public.keyID)
	warnIfWeakKey(material, p.cfg.importPrivateKeyFile)
	return private, public, true, nil
}

// legacyImportRecord returns the key secret the legacy key pair was imported as,
// according to the leader election Lease, or "" if it was never imported.
func (p *kubernetesKeyProvider) legacyImportRecord(ctx context.Context) (string, error) {
	lease, err := p.client.CoordinationV1().Leases(p.cfg.namespace).Get(ctx, p.cfg.leaseName, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		return "", nil
	case err != nil:
		return "", fmt.Errorf("could not read Lease %s to check for an earlier key import: %w", p.cfg.leaseName, err)
	}
	return lease.Annotations[leaseAnnotationLegacyImported], nil
}

// recordLegacyImport marks the legacy key pair as imported on the leader election
// Lease. The Lease outlives all key secrets, so the import never runs again. Failures
// are only logged: the key secret exists, which also prevents another import.
func (p *kubernetesKeyProvider) recordLegacyImport(ctx context.Context, secretName string) {
	leases := p.client.CoordinationV1().Leases(p.cfg.namespace)
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		lease, err := leases.Get(ctx, p.cfg.leaseName, metav1.GetOptions{})
		if err != nil {
			return err
		}
		if lease.Annotations == nil {
			lease.Annotations = map[string]string{}
		}
		lease.Annotations[leaseAnnotationLegacyImported] = secretName
		_, err = leases.Update(ctx, lease, metav1.UpdateOptions{})
		return err
	})
	if err != nil {
		log.Warnf("Could not record the key import on Lease %s: %s", p.cfg.leaseName, err)
	}
}

// managedKeySecretNames lists the names of all managed key secrets in the namespace,
// of any key set, directly from the API server. The import secret itself is never
// counted, even if it happens to carry the managed-by label.
func (p *kubernetesKeyProvider) managedKeySecretNames(ctx context.Context) ([]string, error) {
	selector := labels.SelectorFromSet(labels.Set{keySecretLabelManagedBy: keySecretManagedByValue})
	list, err := p.client.CoreV1().Secrets(p.cfg.namespace).List(ctx, metav1.ListOptions{LabelSelector: selector.String()})
	if err != nil {
		return nil, fmt.Errorf("could not list managed signing key secrets: %w", err)
	}
	names := make([]string, 0, len(list.Items))
	for _, s := range list.Items {
		if s.Name != p.cfg.importSecret {
			names = append(names, s.Name)
		}
	}
	return names, nil
}

// planningRing returns the keys known from the informer cache plus keys this instance
// created that the cache does not reflect yet.
func (p *kubernetesKeyProvider) planningRing() keyRing {
	ring := *p.ring.Load()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.created) == 0 {
		return ring
	}
	keys := append([]*managedKey{}, ring...)
	for _, key := range p.created {
		keys = append(keys, key)
	}
	return newKeyRing(keys)
}

func (p *kubernetesKeyProvider) onChange() {
	p.rebuild()
	for _, ch := range []chan struct{}{p.reconcileCh, p.recordCh} {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// rebuild recomputes the key ring from the informer cache.
func (p *kubernetesKeyProvider) rebuild() {
	// Snapshot under the lock: otherwise a rebuild holding an older snapshot could
	// publish it after a concurrent rebuild already published a newer one.
	p.mu.Lock()
	defer p.mu.Unlock()

	secrets, err := p.lister.List(keySecretSelector(p.cfg.secretPrefix))
	if err != nil {
		log.Errorf("Could not list signing key secrets: %s", err)
		return
	}

	parsed := make(map[string]*managedKey, len(secrets))
	keys := make([]*managedKey, 0, len(secrets))
	for _, secret := range secrets {
		key, ok := p.parsed[secret.Name]
		if !ok || key.resourceVersion == "" || key.resourceVersion != secret.ResourceVersion {
			key, err = parseKeySecret(secret)
			if err != nil {
				log.Warnf("Ignoring invalid signing key secret %s: %s", secret.Name, err)
				continue
			}
		}
		parsed[secret.Name] = key
		keys = append(keys, key)
		delete(p.created, secret.Name)
	}
	p.parsed = parsed

	ring := newKeyRing(keys)
	old := p.ring.Swap(&ring)
	signingKeysGauge.Set(float64(len(ring)))

	if old == nil || keyIDs(*old) != keyIDs(ring) {
		log.Infof("Signing key set changed, now publishing %d key(s): %s", len(ring), keyIDs(ring))
	}
}

func keyIDs(ring keyRing) string {
	s := ""
	for i, key := range ring {
		if i > 0 {
			s += ", "
		}
		s += key.material.public.keyID + " (" + key.name + ", active at " + strconv.FormatInt(key.activeAt.Unix(), 10) + ")"
	}
	return s
}

// awaitFreshCache blocks until the informer cache is confirmed against the API server
// and the key ring is rebuilt from it. It returns false if ctx ends first.
//
// The previous leader may have created or deleted keys right before it lost the lease.
// Planning must only start once the cache is confirmed to reflect them, otherwise a key
// it just created, but whose watch event has not arrived yet, would be created again.
// The informer updates its store before the event handler (onChange) rebuilds the
// ring, so a confirmed cache doesn't imply a current ring: rebuild it here.
func (p *kubernetesKeyProvider) awaitFreshCache(ctx context.Context) bool {
	for {
		err := p.checkFreshness(ctx)
		if err == nil {
			p.rebuild()
			return true
		}
		log.Warnf("Waiting for the signing key cache to catch up before managing keys: %s", err)
		select {
		case <-ctx.Done():
			return false
		case <-time.After(p.timings.retryPeriod):
		}
	}
}
