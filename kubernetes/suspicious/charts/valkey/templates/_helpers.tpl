{{- define "valkey.fullname" -}}
{{- printf "%s-%s" .Release.Name (.Values.nameOverride | default "valkey") | trunc 63 | trimSuffix "-" -}}
{{- end -}}
