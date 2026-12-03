{{- define "acp.name" -}}
{{- .Release.Name | trunc 40 | trimSuffix "-" -}}
{{- end -}}

{{- define "acp.labels" -}}
app.kubernetes.io/name: agent-control-plane
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "acp.selector" -}}
app.kubernetes.io/name: agent-control-plane
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "acp.registry" -}}
{{- if .Values.global.imageRegistry -}}{{ .Values.global.imageRegistry | trimSuffix "/" }}/{{- end -}}
{{- end -}}

{{- define "acp.image" -}}
{{- $repo := .Values.image.repository -}}
{{- if .Values.global.imageRegistry -}}
{{- $repo = printf "%s/%s" (.Values.global.imageRegistry | trimSuffix "/") (base .Values.image.repository) -}}
{{- end -}}
{{- $suffix := ternary "-fips" "" .Values.fips -}}
{{- if .Values.image.digest -}}
{{ $repo }}@{{ .Values.image.digest }}
{{- else -}}
{{ $repo }}:{{ .Values.image.tag | default .Chart.AppVersion }}{{ $suffix }}
{{- end -}}
{{- end -}}

{{- define "acp.opaImage" -}}
{{- $repo := .Values.opa.image.repository -}}
{{- if .Values.global.imageRegistry -}}
{{- $repo = printf "%s/%s" (.Values.global.imageRegistry | trimSuffix "/") (base .Values.opa.image.repository) -}}
{{- end -}}
{{ $repo }}:{{ .Values.opa.image.tag }}
{{- end -}}

{{- define "acp.checkpointsClaim" -}}
{{- .Values.checkpoints.existingClaim | default (printf "%s-checkpoints" (include "acp.name" .)) -}}
{{- end -}}

{{- define "acp.podSecurity" -}}
automountServiceAccountToken: false
{{- with .Values.runtimeClassName }}
runtimeClassName: {{ . }}
{{- end }}
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
securityContext:
  runAsNonRoot: true
  runAsUser: 10001
  fsGroup: 10001
  seccompProfile:
    type: RuntimeDefault
{{- end -}}

{{- define "acp.containerSecurity" -}}
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities:
    drop: ["ALL"]
{{- end -}}

{{/* Secret-backed environment. dbKey selects the database role. */}}
{{- define "acp.secretEnv" -}}
- name: DATABASE_URL
  valueFrom:
    secretKeyRef:
      name: {{ .root.Values.existingSecret }}
      key: {{ .dbKey }}
{{- range $key := list "ACP_API_KEY" "ACP_LEDGER_SIGNING_KEY_B64" "ACP_DELEGATION_SIGNING_KEY_B64" "ACP_DATA_ENCRYPTION_KEY_B64" "ACP_LEDGER_VERIFY_KEYS_B64" "ACP_OPA_TOKEN" "REDIS_URL" }}
- name: {{ $key }}
  valueFrom:
    secretKeyRef:
      name: {{ $.root.Values.existingSecret }}
      key: {{ $key }}
      optional: true
{{- end }}
{{- with .root.Values.extraEnv }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{- define "acp.commonMounts" -}}
- name: tmp
  mountPath: /tmp
- name: vault-token
  mountPath: /var/run/secrets/vault
  readOnly: true
{{- if .Values.vault.tlsSecret }}
- name: vault-tls
  mountPath: /etc/acp/vault-tls
  readOnly: true
{{- end }}
{{- if .Values.opa.tlsSecret }}
- name: opa-tls
  mountPath: /etc/acp/opa-tls
  readOnly: true
{{- end }}
{{- end -}}

{{- define "acp.commonVolumes" -}}
- name: tmp
  emptyDir: {}
- name: vault-token
  secret:
    secretName: {{ .Values.vault.tokenSecret }}
    optional: true
{{- if .Values.vault.tlsSecret }}
- name: vault-tls
  secret:
    secretName: {{ .Values.vault.tlsSecret }}
{{- end }}
{{- if .Values.opa.tlsSecret }}
- name: opa-tls
  secret:
    secretName: {{ .Values.opa.tlsSecret }}
{{- end }}
{{- end -}}
