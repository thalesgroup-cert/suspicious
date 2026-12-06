{{- define "mariadb.fullname" -}}
{{- printf "%s-%s" .Release.Name (.Values.nameOverride | default "mariadb") | trunc 63 | trimSuffix "-" -}}
{{- end -}}
