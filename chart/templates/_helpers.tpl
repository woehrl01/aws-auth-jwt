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
{{- if .Values.keyRotation.importSecret }}
{{- .Values.keyRotation.importSecret }}
{{- else if and .Values.certificateSecretName (hasPrefix "/certs/" .Values.jwt.privateKeyFile) (hasPrefix "/certs/" .Values.jwt.publicKeyFile) }}
{{- .Values.certificateSecretName }}
{{- end }}
{{- end }}

{{/*
Data keys of the import secret. Fall back to the file names of the deprecated
jwt.privateKeyFile / jwt.publicKeyFile values, then to the cert-manager defaults.
*/}}
{{- define "aws-auth-jwt.keyRotationImportPrivateKey" -}}
{{- if .Values.keyRotation.importPrivateKey }}{{ .Values.keyRotation.importPrivateKey }}
{{- else if .Values.jwt.privateKeyFile }}{{ base .Values.jwt.privateKeyFile }}
{{- else }}tls.key{{ end }}
{{- end }}

{{- define "aws-auth-jwt.keyRotationImportPublicKey" -}}
{{- if .Values.keyRotation.importPublicKey }}{{ .Values.keyRotation.importPublicKey }}
{{- else if .Values.jwt.publicKeyFile }}{{ base .Values.jwt.publicKeyFile }}
{{- else }}tls.crt{{ end }}
{{- end }}
