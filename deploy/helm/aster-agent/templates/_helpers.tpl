{{- define "aster-agent.container" -}}
image: {{ required "image.reference is required" .Values.image.reference | quote }}
env:
  - name: ASTER_AGENT_CONFIG_SHA256
    value: {{ .Values.config | toJson | sha256sum | quote }}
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
{{- range list "aster-client-token" "aster-mission-activation" "aster-provisioning-bundle" }}
- name: credentials
  mountPath: /run/secrets/{{ . }}
  subPath: {{ . }}
  readOnly: true
{{- end }}
- name: policy
  mountPath: /run/secrets/aster-credential-policy
  subPath: aster-credential-policy
  readOnly: true
{{- end }}
