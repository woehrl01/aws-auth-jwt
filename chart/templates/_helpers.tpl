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
Key file paths the container actually uses. Entries in env are rendered after
jwt.*, so they take precedence for duplicate variable names.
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
Name of the leader election Lease. Matches the server default
(<KEY_ROTATION_SECRET_PREFIX>-key-rotation) unless overridden via env.
*/}}
{{- define "aws-auth-jwt.keyRotationLeaseName" -}}
{{- get (.Values.env | default dict) "KEY_ROTATION_LEASE_NAME" | default (printf "%s-key-rotation" (include "aws-auth-jwt.fullname" .)) }}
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
