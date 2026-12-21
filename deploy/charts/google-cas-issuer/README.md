# google-cas-issuer

<!-- see https://artifacthub.io/packages/helm/cert-manager/cert-manager-google-cas-issuer for the rendered version -->

## Helm Values

<!-- AUTO-GENERATED -->

#### **imageRegistry** ~ `string`
> Default value:
> ```yaml
> quay.io
> ```

The container registry used for google-cas-issuer images by default. This can include path prefixes (e.g. "artifactory.example.com/docker").

#### **imageNamespace** ~ `string`
> Default value:
> ```yaml
> jetstack
> ```

The repository namespace used for google-cas-issuer images by default.  
Examples:  
- jetstack  
- cert-manager

#### **crds.enabled** ~ `bool`
> Default value:
> ```yaml
> true
> ```

This option decides if the CRDs should be installed as part of the Helm installation.
#### **crds.keep** ~ `bool`
> Default value:
> ```yaml
> true
> ```

This option makes it so that the "helm.sh/resource-policy": keep annotation is added to the CRD. This will prevent Helm from uninstalling the CRD when the Helm release is uninstalled. WARNING: when the CRDs are removed, all cert-manager custom resources  
(Certificates, Issuers, ...) will be removed too by the garbage collector.
#### **replicaCount** ~ `number`
> Default value:
> ```yaml
> 1
> ```

Number of replicas of google-cas-issuer to run.
#### **image.registry** ~ `string`

Deprecated: per-component registry prefix.  
  
If set, this value is *prepended* to the image repository that the chart would otherwise render. This applies both when `image.repository` is set and when the repository is computed from  
`imageRegistry` + `imageNamespace` + `image.name`.  
  
This can produce "double registry" style references such as  
`legacy.example.io/quay.io/jetstack/...`. Prefer using the global  
`imageRegistry`/`imageNamespace` values.

#### **image.name** ~ `string`
> Default value:
> ```yaml
> cert-manager-google-cas-issuer
> ```

The image name for google-cas-issuer.  
This is used (together with `imageRegistry` and `imageNamespace`) to construct the full image reference.

#### **image.repository** ~ `string`
> Default value:
> ```yaml
> ""
> ```

Full repository override (takes precedence over `imageRegistry`, `imageNamespace`, and  
`image.name`).  
Example: quay.io/jetstack/cert-manager-google-cas-issuer

#### **image.tag** ~ `string`

Override the image tag to deploy by setting this variable. If no value is set, the chart's appVersion is used.

#### **image.digest** ~ `string`

Target image digest. Override any tag, if set.  
For example:

```yaml
digest: sha256:0e072dddd1f7f8fc8909a2ca6f65e76c5f0d2fcfb8be47935ae3457e8bbceb20
```

#### **image.pullPolicy** ~ `string`
> Default value:
> ```yaml
> IfNotPresent
> ```

Kubernetes imagePullPolicy on Deployment.
#### **imagePullSecrets** ~ `array`
> Default value:
> ```yaml
> []
> ```

Optional secrets used for pulling the google-cas-issuer container image.
#### **commonLabels** ~ `object`
> Default value:
> ```yaml
> {}
> ```

Labels to apply to all resources.  
On a key collision these win over the chart's own labels, with one exception: the "app" label on the google-cas-issuer Pods must match the Deployment's spec.selector.matchLabels, so it cannot be overridden there. It is still applied to every other resource.
#### **serviceAccount.annotations** ~ `object`
> Default value:
> ```yaml
> {}
> ```

Optional annotations to add to the service account
#### **serviceAccount.automountServiceAccountToken** ~ `bool`

Automount API credentials for the google-cas-issuer ServiceAccount.

#### **app.logLevel** ~ `number`
> Default value:
> ```yaml
> 1
> ```

Verbosity of google-cas-issuer logging.
#### **app.approval.enabled** ~ `bool`
> Default value:
> ```yaml
> true
> ```

enabled determines whether the ClusterRole and ClusterRoleBinding for approval is created. You will want to disable this if you are managing approval RBAC elsewhere from this chart, for example if you create them separately for all installed issuers.
#### **app.approval.subjects[0].kind** ~ `string`
> Default value:
> ```yaml
> ServiceAccount
> ```
#### **app.approval.subjects[0].name** ~ `string`
> Default value:
> ```yaml
> cert-manager
> ```
#### **app.approval.subjects[0].namespace** ~ `string`
> Default value:
> ```yaml
> cert-manager
> ```
#### **app.maxConcurrentReconciles** ~ `number`
> Default value:
> ```yaml
> 1
> ```

Number of concurrent worker threads
#### **app.metrics.port** ~ `number`
> Default value:
> ```yaml
> 9402
> ```

Port for exposing Prometheus metrics on 0.0.0.0 on path '/metrics'.
#### **deploymentAnnotations** ~ `object`
> Default value:
> ```yaml
> {}
> ```

Optional additional annotations to add to the google-cas-issuer Deployment
#### **podAnnotations** ~ `object`
> Default value:
> ```yaml
> {}
> ```

Optional additional annotations to add to the google-cas-issuer Pods
#### **podLabels** ~ `object`
> Default value:
> ```yaml
> {}
> ```

Optional additional labels to add to the google-cas-issuer Pods. On a key collision these win over commonLabels. The "app" label cannot be overridden, because it must match the Deployment's spec.selector.matchLabels.
#### **automountServiceAccountToken** ~ `bool`

Automounting API credentials for the google-cas-issuer pod. The controller needs a token to reach the Kubernetes API. If you set this to false, use `volumes` and `volumeMounts` to mount a projected volume at  
/var/run/secrets/kubernetes.io/serviceaccount containing the `token`,  
`ca.crt` and `namespace` files. For an example, see  
https://cert-manager.io/docs/installation/best-practice/#restrict-auto-mount-of-service-account-tokens

#### **volumes** ~ `array`
> Default value:
> ```yaml
> []
> ```

Additional volumes to add to the google-cas-issuer pod.
#### **volumeMounts** ~ `array`
> Default value:
> ```yaml
> []
> ```

Additional volume mounts to add to the google-cas-issuer container.
#### **resources** ~ `object`
> Default value:
> ```yaml
> {}
> ```

Kubernetes pod resource requests/limits for google-cas-issuer.  
For example:

```yaml
limits:
  cpu: 100m
  memory: 128Mi
requests:
  cpu: 100m
  memory: 128Mi
```
#### **nodeSelector** ~ `object`
> Default value:
> ```yaml
> {}
> ```

Kubernetes node selector: node labels for pod assignment  
For example:

```yaml
kubernetes.io/os: linux
```
#### **affinity** ~ `object`
> Default value:
> ```yaml
> {}
> ```

Kubernetes affinity: constraints for pod assignment  
For example:

```yaml
nodeAffinity:
  requiredDuringSchedulingIgnoredDuringExecution:
    nodeSelectorTerms:
    - matchExpressions:
      - key: foo.bar.com/role
        operator: In
        values:
        - master
```
#### **tolerations** ~ `array`
> Default value:
> ```yaml
> []
> ```

Kubernetes pod tolerations for google-cas-issuer  
For example:  
 - operator: "Exists"
#### **topologySpreadConstraints** ~ `array`
> Default value:
> ```yaml
> []
> ```

List of Kubernetes TopologySpreadConstraints.  
  
For example:

```yaml
topologySpreadConstraints:
- maxSkew: 2
  topologyKey: topology.kubernetes.io/zone
  whenUnsatisfiable: ScheduleAnyway
  labelSelector:
    matchLabels:
      app.kubernetes.io/instance: cert-manager
      app.kubernetes.io/component: controller
```
#### **priorityClassName** ~ `string`
> Default value:
> ```yaml
> ""
> ```

Optional priority class to be used for the google-cas-issuer pods.
#### **nameOverride** ~ `string`

Override the "cert-manager-google-cas-issuer.name" value.


<!-- /AUTO-GENERATED -->