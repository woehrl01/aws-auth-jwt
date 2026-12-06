{{/*
Expand the name of the chart.
*/}}
{{- define "aws-auth-jwt.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
If release name contains chart name it will be used as a full name.
*/}}
{{- define "aws-auth-jwt.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "aws-auth-jwt.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "aws-auth-jwt.labels" -}}
helm.sh/chart: {{ include "aws-auth-jwt.chart" . }}
{{ include "aws-auth-jwt.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "aws-auth-jwt.selectorLabels" -}}
app.kubernetes.io/name: {{ include "aws-auth-jwt.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Create the name of the service account to use
*/}}
{{- define "aws-auth-jwt.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "aws-auth-jwt.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Secret whose key pair is imported as the first managed signing key.
Falls back to the deprecated certificateSecretName so upgrades keep the existing key,
but only if the legacy key paths actually pointed into its /certs mount. Otherwise the
previous setup signed with other files (e.g. from additionalVolumes, which stay mounted),
and those are imported via PRIVATE_KEY_FILE / PUBLIC_KEY_FILE instead.
*/}}
{{- define "aws-auth-jwt.keyRotationImportSecret" -}}
{{- $private := include "aws-auth-jwt.privateKeyFile" . }}
{{- $public := include "aws-auth-jwt.publicKeyFile" . }}
{{- if .Values.keyRotation.importSecret }}
{{- .Values.keyRotation.importSecret }}
{{- else if and .Values.certificateSecretName (hasPrefix "/certs/" $private) (hasPrefix "/certs/" $public) }}
{{- .Values.certificateSecretName }}
{{- end }}
{{- end }}

{{/*
Key file paths the container actually uses. Entries in env replace the chart's
own variables of the same name.
*/}}
{{- define "aws-auth-jwt.privateKeyFile" -}}
{{- get (.Values.env | default dict) "PRIVATE_KEY_FILE" | default .Values.jwt.privateKeyFile }}
{{- end }}

{{- define "aws-auth-jwt.publicKeyFile" -}}
{{- get (.Values.env | default dict) "PUBLIC_KEY_FILE" | default .Values.jwt.publicKeyFile }}
{{- end }}

{{/*
Data keys of the import secret. Fall back to the file names of the effective key
paths (jwt.privateKeyFile / jwt.publicKeyFile or env), then to the cert-manager defaults.
*/}}
{{- define "aws-auth-jwt.keyRotationImportPrivateKey" -}}
{{- $file := include "aws-auth-jwt.privateKeyFile" . }}
{{- if .Values.keyRotation.importPrivateKey }}{{ .Values.keyRotation.importPrivateKey }}
{{- else if $file }}{{ base $file }}
{{- else }}tls.key{{ end }}
{{- end }}

{{- define "aws-auth-jwt.keyRotationImportPublicKey" -}}
{{- $file := include "aws-auth-jwt.publicKeyFile" . }}
{{- if .Values.keyRotation.importPublicKey }}{{ .Values.keyRotation.importPublicKey }}
{{- else if $file }}{{ base $file }}
{{- else }}tls.crt{{ end }}
{{- end }}

{{/*
Name of the leader election Lease, derived the way the server does it:
KEY_ROTATION_LEASE_NAME if set via env, otherwise <secret prefix>-key-rotation, where
the secret prefix is KEY_ROTATION_SECRET_PREFIX if set via env, otherwise the fullname.
Entries in .Values.env replace the chart's own variables of the same name.
*/}}
{{- define "aws-auth-jwt.keyRotationLeaseName" -}}
{{- $env := .Values.env | default dict }}
{{- $prefix := get $env "KEY_ROTATION_SECRET_PREFIX" | default (include "aws-auth-jwt.fullname" .) }}
{{- get $env "KEY_ROTATION_LEASE_NAME" | default (printf "%s-key-rotation" $prefix) }}
{{- end }}

{{/*
The effective shutdown delay: SHUTDOWN_DELAY from .Values.env (it replaces the chart's
own), otherwise shutdownDelay, otherwise the server default of 5s.
*/}}
{{- define "aws-auth-jwt.shutdownDelay" -}}
{{- get (.Values.env | default dict) "SHUTDOWN_DELAY" | default .Values.shutdownDelay | default "5s" | toString }}
{{- end }}

{{/*
Seconds of a Go duration string such as "5s", "1m30s" or "500ms" (as a float string).
Only used to validate terminationGracePeriodSeconds against shutdownDelay.
*/}}
{{- define "aws-auth-jwt.durationSeconds" -}}
{{- $factors := dict "h" 3600.0 "m" 60.0 "s" 1.0 "ms" 0.001 "us" 0.000001 "µs" 0.000001 "ns" 0.000000001 }}
{{- $total := 0.0 }}
{{- range regexFindAll "[0-9.]+(ns|us|µs|ms|s|m|h)" . -1 }}
{{- $num := regexFind "^[0-9.]+" . }}
{{- $total = addf $total (mulf ($num | float64) (get $factors (trimPrefix $num .))) }}
{{- end }}
{{- $total }}
{{- end }}

{{/*
Environment variables set by the chart, as a YAML list. The deployment leaves out the
ones that .Values.env sets, so overrides don't create duplicate entries.
*/}}
{{- define "aws-auth-jwt.chartEnv" -}}
- name: ISSUER
  value: {{ .Values.jwt.issuer | quote }}
- name: METRICS_PORT
  value: {{ .Values.metrics.port | quote }}
{{- with .Values.jwt.publicKeyFile }}
- name: PUBLIC_KEY_FILE
  value: {{ . | quote }}
{{- end }}
{{- with .Values.jwt.privateKeyFile }}
- name: PRIVATE_KEY_FILE
  value: {{ . | quote }}
{{- end }}
- name: SIGNING_ALGORITHM
  value: {{ .Values.jwt.signingAlgorithm | default "RS256" | quote }}
{{- if .Values.jwt.tokenExpirationHours }}
- name: TOKEN_EXPIRATION_HOURS
  value: {{ .Values.jwt.tokenExpirationHours | quote }}
{{- else if .Values.jwt.tokenExpirationDuration }}
- name: TOKEN_EXPIRATION_DURATION
  value: {{ .Values.jwt.tokenExpirationDuration | quote }}
{{- end }}
{{- with .Values.jwt.iamServerId }}
- name: IAM_SERVER_ID
  value: {{ . | quote }}
{{- end }}
{{- with .Values.shutdownDelay }}
- name: SHUTDOWN_DELAY
  value: {{ . | quote }}
{{- end }}
{{- if or .Values.opa.policyInline .Values.opa.additionalFiles }}
- name: OPA_POLICY_FOLDER
  value: /policy/
{{- end }}
{{- if .Values.opa.allowPermissivePolicy }}
- name: ALLOW_PERMISSIVE_POLICY
  value: "true"
{{- end }}
{{- if .Values.kubernetesAuth.enabled }}
- name: KUBERNETES_AUTH_ENABLED
  value: "true"
- name: KUBERNETES_AUTH_AUDIENCE
  value: {{ .Values.kubernetesAuth.audience | quote }}
- name: KUBERNETES_AUTH_MAX_TOKEN_TTL
  value: {{ .Values.kubernetesAuth.maxTokenTTL | quote }}
{{- with .Values.kubernetesAuth.caFile }}
- name: KUBERNETES_AUTH_CA_FILE
  value: {{ . | quote }}
{{- end }}
{{- end }}
{{- with .Values.logLevel }}
- name: LOG_LEVEL
  value: {{ . | quote }}
{{- end }}
{{- with .Values.keyRotation }}
{{- if .enabled }}
- name: KEY_ROTATION_ENABLED
  value: "true"
- name: KEY_ROTATION_SECRET_PREFIX
  value: {{ include "aws-auth-jwt.fullname" $ | quote }}
- name: KEY_ROTATION_INTERVAL
  value: {{ .interval | quote }}
- name: KEY_ROTATION_PREPUBLISH
  value: {{ .prePublish | quote }}
- name: KEY_ROTATION_RETENTION_GRACE
  value: {{ .retentionGrace | quote }}
{{- with include "aws-auth-jwt.keyRotationImportSecret" $ }}
- name: KEY_ROTATION_IMPORT_SECRET
  value: {{ . | quote }}
- name: KEY_ROTATION_IMPORT_PRIVATE_KEY
  value: {{ include "aws-auth-jwt.keyRotationImportPrivateKey" $ | quote }}
- name: KEY_ROTATION_IMPORT_PUBLIC_KEY
  value: {{ include "aws-auth-jwt.keyRotationImportPublicKey" $ | quote }}
{{- end }}
- name: POD_NAME
  valueFrom:
    fieldRef:
      fieldPath: metadata.name
- name: POD_NAMESPACE
  valueFrom:
    fieldRef:
      fieldPath: metadata.namespace
{{- end }}
{{- end }}
{{- end }}
