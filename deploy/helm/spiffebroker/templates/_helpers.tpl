{{/* Chart name, truncated to the 63-character DNS label limit. */}}
{{- define "spiffebroker.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Fully qualified app name. Suffixes (-headless, -admin, -migrate, ...) are
appended to it, so it is truncated to leave room for them.
*/}}
{{- define "spiffebroker.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 50 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 50 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 50 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "spiffebroker.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "spiffebroker.labels" -}}
helm.sh/chart: {{ include "spiffebroker.chart" . }}
{{ include "spiffebroker.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: spiffebroker
{{- end }}

{{- define "spiffebroker.selectorLabels" -}}
app.kubernetes.io/name: {{ include "spiffebroker.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/* Labels for one component: include "spiffebroker.componentLabels" (list . "broker") */}}
{{- define "spiffebroker.componentLabels" -}}
{{ include "spiffebroker.labels" (index . 0) }}
app.kubernetes.io/component: {{ index . 1 }}
{{- end }}

{{- define "spiffebroker.componentSelectorLabels" -}}
{{ include "spiffebroker.selectorLabels" (index . 0) }}
app.kubernetes.io/component: {{ index . 1 }}
{{- end }}

{{- define "spiffebroker.image" -}}
{{- if .Values.image.digest }}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest }}
{{- else }}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) }}
{{- end }}
{{- end }}

{{- define "spiffebroker.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "spiffebroker.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "spiffebroker.secretName" -}}
{{- default (printf "%s-secrets" (include "spiffebroker.fullname" .)) .Values.secrets.existingSecret }}
{{- end }}

{{- define "spiffebroker.tlsSecretName" -}}
{{- default (printf "%s-tls" (include "spiffebroker.fullname" .)) .Values.tls.secretName }}
{{- end }}

{{- define "spiffebroker.servicePort" -}}
{{- if .Values.service.port }}
{{- .Values.service.port }}
{{- else if .Values.tls.enabled }}
{{- 443 }}
{{- else }}
{{- 80 }}
{{- end }}
{{- end }}

{{/* The names the Services answer to inside the cluster, for the certificate. */}}
{{- define "spiffebroker.serviceDNSNames" -}}
{{- $ns := .Release.Namespace }}
{{- range $svc := list (include "spiffebroker.fullname" .) (printf "%s-headless" (include "spiffebroker.fullname" .)) }}
- {{ $svc }}
- {{ $svc }}.{{ $ns }}
- {{ $svc }}.{{ $ns }}.svc
- {{ $svc }}.{{ $ns }}.svc.cluster.local
{{- end }}
{{- end }}

{{/* SPIFFEBROKER_PUBLIC_URL: config.publicURL, the ingress or the Service. */}}
{{- define "spiffebroker.publicURL" -}}
{{- if .Values.config.publicURL }}
{{- .Values.config.publicURL | trimSuffix "/" }}
{{- else if .Values.ingress.enabled }}
{{- $host := (first .Values.ingress.hosts).host }}
{{- printf "%s://%s" (ternary "https" "http" (gt (len .Values.ingress.tls) 0)) $host }}
{{- else }}
{{- $port := include "spiffebroker.servicePort" . | int }}
{{- $scheme := ternary "https" "http" .Values.tls.enabled }}
{{- $default := ternary 443 80 .Values.tls.enabled }}
{{- printf "%s://%s.%s.svc" $scheme (include "spiffebroker.fullname" .) .Release.Namespace }}
{{- if ne $port $default }}:{{ $port }}{{ end }}
{{- end }}
{{- end }}

{{/* Fails rendering early on values the broker would reject at startup. */}}
{{- define "spiffebroker.validate" -}}
{{- if not .Values.secrets.existingSecret }}
{{- range $field := list "databaseURL" "migrateDatabaseURL" "keyEncryptionKey" }}
{{- if not (index $.Values.secrets $field) }}
{{- fail (printf "secrets.%s is required unless secrets.existingSecret is set" $field) }}
{{- end }}
{{- end }}
{{- if .Values.platformAdmin.enabled }}
{{- if lt (len .Values.secrets.platformAdminToken) 32 }}
{{- fail "secrets.platformAdminToken must be at least 32 characters with platformAdmin.enabled (openssl rand -hex 32)" }}
{{- end }}
{{- end }}
{{- if and .Values.secrets.rotatingKeyEncryptionKey (not .Values.secrets.previousKeyEncryptionKeys) }}
{{- fail "secrets.previousKeyEncryptionKeys is required with secrets.rotatingKeyEncryptionKey" }}
{{- end }}
{{- end }}
{{- if and .Values.tls.certManager.enabled (not .Values.tls.enabled) }}
{{- fail "tls.certManager.enabled requires tls.enabled" }}
{{- end }}
{{- if and .Values.tls.certManager.enabled (not .Values.tls.certManager.issuerRef.name) }}
{{- fail "tls.certManager.issuerRef.name is required with tls.certManager.enabled" }}
{{- end }}
{{- if and .Values.ingress.enabled (not .Values.ingress.hosts) }}
{{- fail "ingress.hosts needs at least one host with ingress.enabled" }}
{{- end }}
{{- if and .Values.autoscaling.enabled (gt (int .Values.autoscaling.minReplicas) (int .Values.autoscaling.maxReplicas)) }}
{{- fail "autoscaling.minReplicas must not exceed autoscaling.maxReplicas" }}
{{- end }}
{{- end }}

{{/* Pod spread across zones and nodes, when topologySpread.enabled. */}}
{{- define "spiffebroker.topologySpread" -}}
topologySpreadConstraints:
{{- range $key := list "topology.kubernetes.io/zone" "kubernetes.io/hostname" }}
  - maxSkew: {{ $.Values.topologySpread.maxSkew }}
    topologyKey: {{ $key }}
    whenUnsatisfiable: {{ $.Values.topologySpread.whenUnsatisfiable }}
    labelSelector:
      matchLabels:
        {{- include "spiffebroker.componentSelectorLabels" (list $ "broker") | nindent 8 }}
    matchLabelKeys:
      - pod-template-hash
{{- end }}
{{- end }}

{{/* Admin-port probes: startup covers the database connection retries. */}}
{{- define "spiffebroker.probes" -}}
startupProbe:
  httpGet:
    path: /healthz
    port: admin
  periodSeconds: 2
  failureThreshold: 60
livenessProbe:
  httpGet:
    path: /healthz
    port: admin
  periodSeconds: 10
  timeoutSeconds: 3
  failureThreshold: 3
readinessProbe:
  httpGet:
    path: /readyz
    port: admin
  periodSeconds: 5
  timeoutSeconds: 3
  failureThreshold: 2
{{- end }}

{{/* Extra environment variables from a map, sorted by name. */}}
{{- define "spiffebroker.extraEnv" -}}
{{- $env := list }}
{{- range $name, $value := . }}
{{- $env = append $env (dict "name" $name "value" (toString $value)) }}
{{- end }}
{{- toYaml $env }}
{{- end }}

{{/*
Secret files: (list . "broker") mounts what the broker reads, (list .
"migrate") only the owner's database URL. Each file appears under
/etc/spiffebroker/secrets with the name of its values key.
*/}}
{{- define "spiffebroker.secretItems" -}}
{{- $root := index . 0 }}
{{- $keys := $root.Values.secrets.keys }}
{{- if eq (index . 1) "migrate" }}
- key: {{ $keys.migrateDatabaseURL }}
  path: migrate-database-url
{{- else }}
- key: {{ $keys.databaseURL }}
  path: database-url
- key: {{ $keys.keyEncryptionKey }}
  path: key-encryption-key
{{- if $root.Values.platformAdmin.enabled }}
- key: {{ $keys.platformAdminToken }}
  path: platform-admin-token
{{- end }}
{{- if $root.Values.secrets.rotatingKeyEncryptionKey }}
- key: {{ $keys.previousKeyEncryptionKeys }}
  path: previous-key-encryption-keys
{{- end }}
{{- end }}
{{- end }}

{{/*
Volumes and mounts shared by the broker and the migration Job: the secret
files and, with databaseCA.configMap, the database CA bundle at the fixed
path the database URLs reference.
*/}}
{{- define "spiffebroker.volumes" -}}
{{- $root := index . 0 }}
- name: secrets
  secret:
    secretName: {{ include "spiffebroker.secretName" $root }}
    defaultMode: 0440
    items:
      {{- include "spiffebroker.secretItems" . | trim | nindent 6 }}
{{- with $root.Values.databaseCA }}
{{- if .configMap }}
- name: database-ca
  configMap:
    name: {{ .configMap }}
    items:
      - key: {{ .key }}
        path: ca.crt
{{- end }}
{{- end }}
{{- end }}

{{- define "spiffebroker.volumeMounts" -}}
- name: secrets
  mountPath: /etc/spiffebroker/secrets
  readOnly: true
{{- if .Values.databaseCA.configMap }}
- name: database-ca
  mountPath: /etc/spiffebroker/database-ca
  readOnly: true
{{- end }}
{{- end }}
