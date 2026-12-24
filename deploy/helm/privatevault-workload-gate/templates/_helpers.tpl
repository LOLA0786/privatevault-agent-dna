{{- define "gate.name" -}}
{{- printf "%s-workload-gate" .Release.Name -}}
{{- end -}}

{{- define "gate.selector" -}}
app.kubernetes.io/name: privatevault-workload-gate
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "gate.labels" -}}
{{ include "gate.selector" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "gate.image" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (default (printf "v%s" .Chart.AppVersion) .Values.image.tag) -}}
{{- end -}}
{{- end -}}

{{/* Where any Pod of this chart may run. */}}
{{- define "gate.nodes" -}}
{{- with .Values.nodeSelector -}}
nodeSelector: {{- toYaml . | nindent 2 }}
{{ end -}}
{{- with .Values.tolerations -}}
tolerations: {{- toYaml . | nindent 2 }}
{{ end -}}
{{- end -}}

{{- define "gate.podSecurity" -}}
runAsNonRoot: true
runAsUser: 10001
runAsGroup: 10001
fsGroup: 10001
seccompProfile: {type: RuntimeDefault}
{{- end -}}

{{- define "gate.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities: {drop: ["ALL"]}
{{- end -}}

{{/* What the schema cannot say. */}}
{{- define "gate.validate" -}}
{{- if gt (len (include "gate.name" .)) 63 -}}
{{- fail "the release name is too long" -}}
{{- end -}}
{{- range .Values.governedNamespaces -}}
{{- if or (eq . $.Release.Namespace) (eq . "default") (hasPrefix "kube-" .) -}}
{{- fail (printf "%s cannot be governed: the gate stops everything in a governed namespace that has no permit" .) -}}
{{- end -}}
{{- end -}}
{{- if and (not .Values.alarm.url) (not .Values.alarm.nobodyIsTold) -}}
{{- fail "set alarm.url, or alarm.nobodyIsTold=true: then nobody hears that the cluster no longer asks the gate" -}}
{{- end -}}
{{- if and .Values.alarm.url .Values.alarm.nobodyIsTold -}}
{{- fail "alarm.url and alarm.nobodyIsTold contradict each other" -}}
{{- end -}}
{{- $seen := dict -}}
{{- range $agent := .Values.agents -}}
{{- range .users -}}
{{- if hasKey $seen . -}}
{{- fail (printf "%s is listed for two agents" .) -}}
{{- end -}}
{{- $_ := set $seen . $agent.name -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* The settings of docs/WORKLOAD-GATE.md. */}}
{{- define "gate.settings" -}}
{{- $keys := "/etc/gate/keys" -}}
{{- $account := "/var/run/secrets/kubernetes.io/serviceaccount" -}}
{{- $agents := dict -}}
{{- $budgets := dict -}}
{{- range $agent := .Values.agents -}}
{{- $_ := set $budgets $agent.name $agent.budget -}}
{{- range $agent.users -}}
{{- $_ := set $agents . $agent.name -}}
{{- end -}}
{{- end -}}
{{- $canaries := prepend .Values.network.moreCanaries (dict "ip" .Values.network.canaryIP "port" 8080) -}}
{{- $alarm := dict "url" .Values.alarm.url "key_file" (printf "%s/alarm.key" $keys) -}}
{{- if .Values.alarm.privateCA -}}
{{- $_ := set $alarm "ca_file" (printf "%s/alarm-ca.pem" $keys) -}}
{{- end -}}
{{- dict
  "receiver_id" .Values.receiver.id
  "destination" .Values.receiver.destination
  "trust_bundle_file" (printf "%s/trust-bundle.json" $keys)
  "receipt_key_file" (printf "%s/receipt.key" $keys)
  "receipt_key_id" .Values.receiptKeyId
  "data_directory" "/data"
  "namespaces" .Values.governedNamespaces
  "agents" $agents
  "budgets" $budgets
  "revocations" (dict "url" .Values.privatevault.revocationsUrl "api_key_file" (printf "%s/revocations.key" $keys))
  "kubernetes" (dict "server" "https://kubernetes.default.svc" "ca_file" (printf "%s/ca.crt" $account) "token_file" (printf "%s/token" $account))
  "identity" (printf "system:serviceaccount:%s:%s" .Release.Namespace (include "gate.name" .))
  "network" (dict "guard_image" .Values.network.guardImage "canaries" $canaries "never" .Values.network.never)
  "canary_listen" nil
  "webhook_file" "/etc/gate/webhook.yaml"
  "alarm" (ternary $alarm nil (ne .Values.alarm.url ""))
  "listen" (dict "host" "0.0.0.0" "port" .Values.port "cert_file" (printf "%s/tls.crt" $keys) "key_file" (printf "%s/tls.key" $keys))
  "interval_seconds" .Values.intervalSeconds
  | toPrettyJson -}}
{{- end -}}
