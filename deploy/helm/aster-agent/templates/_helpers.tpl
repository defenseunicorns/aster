{{- define "aster-agent.container" -}}
image: {{ required "image.reference is required" .Values.image.reference | quote }}
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities:
    drop: ["ALL"]
resources:
  {{- toYaml .Values.resources | nindent 2 }}
{{- end }}

{{- define "aster-agent.inputMounts" -}}
- name: config
  mountPath: /etc/aster/agent.json
  subPath: agent.json
  readOnly: true
- name: credentials
  mountPath: /run/secrets/mission.bundle
  subPath: mission.bundle
  readOnly: true
{{- end }}
