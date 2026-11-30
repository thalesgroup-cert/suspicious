{{/*
suspicious.name - chart name, used as the base of every resource name
*/}}
{{- define "suspicious.name" -}}
{{- .Chart.Name -}}
{{- end -}}

{{/*
suspicious.fullname - release-qualified base name for all resources
*/}}
{{- define "suspicious.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name (include "suspicious.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{/*
suspicious.labels - standard label block, every resource includes this
*/}}
{{- define "suspicious.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/*
suspicious.mysqlHost - Service name of the mariadb subchart (charts/mariadb): <release>-<nameOverride>
*/}}
{{- define "suspicious.mysqlHost" -}}
{{- printf "%s-%s" .Release.Name .Values.mysql.nameOverride -}}
{{- end -}}

{{/*
suspicious.brokerHost / suspicious.cacheHost - Service names of the valkey subchart (charts/valkey): <release>-<nameOverride>
*/}}
{{- define "suspicious.brokerHost" -}}
{{- printf "%s-%s" .Release.Name .Values.broker.nameOverride -}}
{{- end -}}

{{- define "suspicious.cacheHost" -}}
{{- printf "%s-%s" .Release.Name .Values.cache.nameOverride -}}
{{- end -}}

{{/*
suspicious.generated - internal passwords as a JSON dict of plain strings. Computed once per render
and memoized in .Values._generated: settings.json and the <release>-generated Secret must see the same
random value on a first install, and two randAlphaNum calls would differ. Each value is the live
<release>-generated value, else random. Letters and digits only: they go into a redis:// URL.
*/}}
{{- define "suspicious.generated" -}}
{{- if not (hasKey .Values "_generated") -}}
{{- $current := (lookup "v1" "Secret" .Release.Namespace (printf "%s-generated" .Release.Name)).data | default dict -}}
{{- $gen := dict -}}
{{- /* A password the user set in values wins; else the live one; else random. */ -}}
{{- $given := dict "DB_PASSWORD" (.Values.mysql.auth.password | default "") "DB_ROOT_PASSWORD" (.Values.mysql.auth.rootPassword | default "") -}}
{{- range $key, $length := dict "DB_PASSWORD" 32 "DB_ROOT_PASSWORD" 32 "REDIS_BROKER_PASSWORD" 32 "REDIS_CACHE_PASSWORD" 32 "CHROMA_TOKEN" 48 "AI_INFERENCE_TOKEN" 48 -}}
{{- $_ := set $gen $key ((index $given $key) | default (index $current $key | default "" | b64dec) | default (randAlphaNum ($length | int))) -}}
{{- end -}}
{{- $_ := set .Values "_generated" $gen -}}
{{- end -}}
{{- toJson .Values._generated -}}
{{- end -}}

{{/*
suspicious.containerSecurityContext - applied to every container this chart defines: no privilege
escalation and the runtime's default seccomp profile (values containerSecurityContext).
suspicious.containerSecurityContextNonRoot - the same, plus every capability dropped and the fixed
non-root uid/gid of the backend and feeder images (APP_UID/APP_GID 1000). A numeric user is needed:
the images say `USER suspicious` by name, which runAsNonRoot cannot verify.
*/}}
{{- define "suspicious.containerSecurityContext" -}}
securityContext:
  {{- toYaml .Values.containerSecurityContext | nindent 2 }}
{{- end -}}

{{- define "suspicious.containerSecurityContextNonRoot" -}}
securityContext:
  {{- mergeOverwrite (deepCopy .Values.containerSecurityContext) (dict "runAsNonRoot" true "runAsUser" 1000 "runAsGroup" 1000 "capabilities" (dict "drop" (list "ALL"))) | toYaml | nindent 2 }}
{{- end -}}

{{/*
suspicious.containerSecurityContextUid - the base context, every capability dropped and a fixed non-root
uid/gid, for images that start as root by default but run as an unprivileged user when asked (nginx 101,
Chroma 1000). Call with (dict "ctx" $ "uid" 101).
*/}}
{{- define "suspicious.containerSecurityContextUid" -}}
securityContext:
  {{- mergeOverwrite (deepCopy .ctx.Values.containerSecurityContext) (dict "runAsNonRoot" true "runAsUser" .uid "runAsGroup" .uid "capabilities" (dict "drop" (list "ALL"))) | toYaml | nindent 2 }}
{{- end -}}
