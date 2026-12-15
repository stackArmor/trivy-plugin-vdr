# Internet Reachability Evaluation

`vdr` records asset exposure when collected platform metadata shows a public path to the affected workload and no supported access-protection control blocks unauthenticated internet access. A finding is IRV for FedRAMP remediation only when that asset exposure is present **and** the finding's CVSS vector explicitly has `AV:N`; missing or non-network attack vectors are NIRV. Asset exposure metadata remains independent of individual CVEs.

## Cloud Run

Cloud Run jobs are never counted as internet-reachable. Cloud Run services are evaluated from service ingress settings, IAM policy, and, for load-balancer-only ingress, public HTTP(S) load balancer metadata.

When a Cloud Run service is publicly reachable via `ingress: all` (`allUsers` invoker), JSON output includes an `exposure.routes` entry with `kind: "CloudRun"`, the service URI hostname, the serving container port, and backend protocol metadata derived from Cloud Run's HTTP/HTTPS front end: `backendProtocol: "HTTP"`, `backendServicePortProtocol: "TCP"`, and by default `backendProtocolVersion: "HTTP1"` with `alpn: ["http/1.1"]` (or `backendProtocolVersion: "HTTP2"`, `backendAppProtocol: "h2c"`, `alpn: ["h2c"]` when the container port is explicitly named `h2c`; unknown non-empty port names fail closed without asserting a protocol version).

When load-balancer route details are available, JSON output includes `exposure.routes` metadata such as forwarding rule, URL map, target proxy, hostnames, paths, rewrites, backend service, selected backend Service port, targetPort, appProtocol, and the target Cloud Run service's backend protocol metadata (`backendProtocol`, `backendProtocolVersion`, `backendAppProtocol`, `backendServicePortProtocol`, `alpn`). These fields do not change asset-level reachability decisions by themselves; downstream platforms such as ThreatAlert (TSW) use them to evaluate finding-level protocol disjointness.

```mermaid
flowchart TD
    cr[Cloud Run resource] --> kind{Resource kind?}
    kind -->|Job| crNoJob[Not internet-reachable]
    kind -->|Service| ingress{Service ingress}

    ingress -->|all| invoker{IAM grants allUsers<br/>roles/run.invoker?}
    invoker -->|yes| crYesAll[Internet-reachable]
    invoker -->|no| crNoIam[Not internet-reachable]

    ingress -->|internal| crNoInternal[Not internet-reachable]

    ingress -->|internal-and-cloud-load-balancing| lb{Public HTTP(S)<br/>load balancer targets service?}
    lb -->|no| crNoLb[Not internet-reachable]
    lb -->|yes| iap{Cloud Run backend<br/>IAP enabled?}
    iap -->|yes| crNoIap[Not internet-reachable]
    iap -->|no| crYesLb[Internet-reachable]
```

## AWS ECS

The ECS source defaults to inventorying task definitions referenced by active ECS services (including active deployments and task sets) or currently running tasks (`--task-definition-scope in-use`), and supports `--task-definition-scope latest` (in-use plus the latest `ACTIVE` revision per family) or `--task-definition-scope all` (every `ACTIVE` revision). Runtime metadata is attached to each resource. Runtime status values are:

- `observed_running`: at least one current running task uses the task definition.
- `service_desired`: an ECS service desires tasks for the task definition, even if none are running at collection time.
- `scheduled`: an EventBridge Scheduler or EventBridge Rule target can run the task definition. The status is modeled for schedule evidence, but AWS EventBridge schedule collection is not yet implemented.
- `standalone_recent`: a recently observed one-off task uses the task definition.
- `defined_only`: the task definition exists, but no service, schedule, or running task evidence was collected.

`defined_only` task definitions are not counted as internet-reachable by default. ECS reachability is counted only when runtime evidence can be tied to a public path, such as an internet-facing ALB/NLB service path or a running awsvpc task ENI with a public IP and a security group allowing internet ingress to a mapped container port.

```mermaid
flowchart TD
    td[ECS task definition] --> runtime{Runtime status}
    runtime -->|defined_only| noRuntime[Not internet-reachable]
    runtime -->|observed_running / service_desired / scheduled / standalone_recent| path{Public path found?}
    path -->|Internet-facing ALB/NLB targets service| yesLb[Internet-reachable]
    path -->|Public task ENI + open security group to container port| yesEni[Internet-reachable]
    path -->|No supported public path| noPath[Not internet-reachable]
```

ECS task-definition `repositoryCredentials` Secrets Manager values are used only for scan-time registry authentication. Reports include secret counts/source types, not secret values.

## Kubernetes Ingress And Gateway

Kubernetes route evaluation starts from Ingress and Gateway API objects, resolves their backend Services, then maps those Services to selected workload pods and containers. Provider-specific public/private class and scheme metadata decides whether the route represents a public path.

Service selectors are matched against actual pod or pod-template labels, never workload-controller metadata labels. Batch `Job` and `CronJob` resources are excluded from stable Service-backed internet exposure; a matching label on a batch controller does not make that resource IRV.

```mermaid
flowchart TD
    route[Ingress or Gateway API route] --> provisioned{Route is serving traffic?}
    provisioned -->|Ingress without load balancer status| routeNoStatus[Not internet-reachable]
    provisioned -->|Gateway route or provisioned Ingress| backend{Backend Service can be resolved?}

    backend -->|no| routeNoBackend[Not internet-reachable]
    backend -->|cross-namespace Gateway backend| grant{Matching ReferenceGrant?}
    grant -->|no| routeNoGrant[Not internet-reachable]
    grant -->|yes| routeClass
    backend -->|same namespace or Ingress backend| routeClass{Public route class or scheme?}

    routeClass -->|GKE external Gateway class| protection
    routeClass -->|GKE Ingress class gce| protection
    routeClass -->|AWS ALB internet-facing Ingress| awsAuth
    routeClass -->|AWS Gateway LoadBalancerConfiguration internet-facing| awsAuth
    routeClass -->|internal or unknown| routeNoClass[Not internet-reachable]

    protection{GKE IAP enabled<br/>for selected backend?}
    protection -->|yes| routeNoIap[Not internet-reachable]
    protection -->|no| routeYes[Internet-reachable]

    awsAuth{AWS OIDC or Cognito<br/>authentication configured?}
    awsAuth -->|yes| routeYesProtected[Internet-reachable<br/>with access-protection evidence]
    awsAuth -->|no| routeYes
```

Notes:

- GKE Gateway is public only for known external GKE Gateway classes.
- GKE Ingress is public for `gce`; `gce-internal` is not public.
- GKE IAP is detected through `GCPBackendPolicy` for Gateway backends and `BackendConfig` for Ingress backends. Ingress `BackendConfig` lookup follows the Service port selected by the route; per-port mappings override `default`.
- AWS ALB Ingress and AWS Gateway are public only when their scheme or load balancer configuration is `internet-facing`.
- AWS `oidc` and `cognito` authentication are recorded as access-protection evidence, but the backend still has an internet-facing route.
- If an unprovisioned Ingress and a Gateway both target the same Service, the Gateway route can still make the workload internet-reachable.
- JSON output includes informational `exposure.routes` metadata when available. Ingress metadata can include hostnames and paths. Gateway API metadata can include hostnames, path matches, header matches, URL rewrite filters, request redirects, backend Service references, selected backend Service port details, and provider-derived protocol hints.
- AWS ALB Ingress protocol hints are derived from `alb.ingress.kubernetes.io/backend-protocol` and `alb.ingress.kubernetes.io/backend-protocol-version`; Service annotations take precedence over Ingress annotations when both are present.
- AWS Gateway protocol hints are derived from `gateway.k8s.aws` `TargetGroupConfiguration.spec.protocol` and `spec.protocolVersion` for the selected backend Service.
- GKE native Ingress backend protocol hints are derived from `cloud.google.com/app-protocols` or `service.alpha.kubernetes.io/app-protocols` on the selected backend Service when the referenced Service port can be resolved (`HTTP`/`HTTP1` with `alpn: ["http/1.1"]` by default when no explicit `HTTP2`/`HTTPS` override is declared, failing closed on unsupported protocol values).
- GKE external Gateway (`HTTPRoute`) backend protocol hints resolve from `ServicePort.appProtocol` and `BackendTLSPolicy` (`HTTP`/`HTTP1` with `alpn: ["http/1.1"]` by default for standard HTTP backends; `h2c`/`HTTP2`/`gRPC` protocols report `HTTP2`/`GRPC` instead of `HTTP1`, and unknown `appProtocol` values fail closed).
- `ingress-nginx` Ingress backend protocol hints are derived from `nginx.ingress.kubernetes.io/backend-protocol`, `nginx.ingress.kubernetes.io/proxy-http-version` (defaulting to `HTTP`/`HTTP1` with `alpn: ["http/1.1"]` for standard HTTP/HTTPS proxy routes), and `nginx.ingress.kubernetes.io/ssl-passthrough` (which sets `tlsPassthrough: true` and `vdr:exposedTlsPassthrough` so downstream evaluators never treat passthrough TLS as terminated HTTP). Canary Ingresses and unrecognized classes or protocols fail closed without asserting a backend protocol.

### Operator-declared classes

When an edge load balancer is built outside Kubernetes (for example ingress-nginx
or a custom Gateway fronted by a standalone-NEG / Terraform L7 LB), the cluster
cannot infer reachability. An operator can declare it two ways:

- **Per-resource label** `vdr.fedramp.io/internet-reachable` on an `IngressClass`
  (`true` treats every Ingress using that class as public; `false` suppresses even
  a built-in public class such as `gce`).
- **Central ConfigMap list** in `fedramp-vdr-trivy/vdr-fedramp`. List class names under
  `internetAccessibleIngressClasses` and/or `internetAccessibleGatewayClasses`;
  any Ingress/Gateway using a listed class is treated as internet-reachable. This
  avoids labeling resources directly, which is brittle when labels are applied by a
  Helm chart onto undesired resources or reverted by a managed reconciler. Each
  value is a YAML list, or a newline- or comma-separated string of class names.

  ```yaml
  data:
    internetAccessibleIngressClasses: |
      - nginx
    internetAccessibleGatewayClasses: |
      - istio
    # WAF, L7, OWASP, or DDoS protections alone do not make a public load
    # balancer non-internet-reachable. Only sufficiently strict IP
    # whitelisting qualifies; a WAF may implement that allowlist.
    notInternetAccessibleIngressClasses: |
      - nginx-restricted
    notInternetAccessibleGatewayClasses: |
      - istio-restricted
    notInternetAccessibleServices: |
      - ingress-nginx/ingress-nginx-controller
  ```

  The negative lists require sufficiently strict upstream IP allowlisting and
  suppress both positive lists and built-in public-class detection. A WAF may
  implement that allowlist, but WAF, L7, OWASP, or DDoS protections alone do
  not make a public load balancer non-internet-reachable. For an
  IngressClass, a per-class `vdr.fedramp.io/internet-reachable` label (including
  `false`) remains most-specific and wins over either ConfigMap list. GatewayClass
  has no label mechanism, so the ConfigMap lists are its class-level overrides.
  If the same class appears in both positive and negative lists, positive wins
  and the plugin emits a non-failing `ERROR` describing the conflict.

## Kubernetes Service LoadBalancer

A `Service` of type `LoadBalancer` can expose the pods it selects directly. This catches data-path pods for ingress and gateway controllers such as Traefik, ingress-nginx, and Envoy without relying on controller names.

Use an exact `namespace/name` entry in `notInternetAccessibleServices` when a
direct LoadBalancer Service has the same operator-attested strict IP allowlist.
An explicit `vdr.fedramp.io/internet-reachable` label on the Service remains
more specific than this central list. Class-level negative declarations do not
implicitly suppress Services because Kubernetes has no reliable generic mapping
from an IngressClass or GatewayClass to its implementing Service.

For direct `Service type=LoadBalancer` exposure, `exposure.routes` includes one route metadata entry per Service port so multi-port Services preserve which ports are externally reachable. For AWS NLB Services, `exposure.routes` also records `service.beta.kubernetes.io/aws-load-balancer-alpn-policy` when present and expands known policies into normalized ALPN hints such as `h2` and `http/1.1`.

```mermaid
flowchart TD
    svc[Service] --> type{Service type}
    type -->|LoadBalancer| lbStatus{External load balancer<br/>address provisioned?}
    type -->|Other| svcOther[No direct Service exposure]

    lbStatus -->|no| svcNoStatus[Not internet-reachable]
    lbStatus -->|yes| internal{Internal load balancer<br/>annotation present?}

    internal -->|yes| svcInternal[Not internet-reachable]
    internal -->|no| selected{Service selector<br/>matches workload pods?}

    selected -->|no| svcNoPods[No affected workload marked]
    selected -->|yes| svcYes[Selected pods are<br/>internet-reachable]
```

Internal load balancer annotations include:

- GKE: `networking.gke.io/load-balancer-type: Internal`
- AWS: `aws-load-balancer-scheme: internal`
- Azure: `azure-load-balancer-internal: "true"`

## Kubernetes Service NodePort

NodePort reachability depends on node public IPs and firewall rules, which are not reliably visible from Kubernetes API objects alone. `vdr` records unlabeled NodePort Services as advisory evidence but does not count them as internet-reachable unless the operator labels the Service.

```mermaid
flowchart TD
    np[Service type NodePort] --> label{Label<br/>vdr.fedramp.io/internet-reachable-nodePort}
    label -->|true| npYes[Internet-reachable]
    label -->|false| npNo[Not internet-reachable]
    label -->|absent| npAdvisory[Advisory only:<br/>not counted as internet-reachable]
```

## Container Exposure Inheritance

When a workload is internet-reachable, normal containers inherit that exposure. Init containers do not inherit exposure unless they are sidecar-style init containers with restart policy `Always`.

```mermaid
flowchart TD
    exposed[Workload has internet-reachable route] --> container{Container type}
    container -->|regular container| inheritYes[Container inherits exposure]
    container -->|init container| restart{Restart policy Always?}
    restart -->|yes| inheritYes
    restart -->|no| inheritNo[Container does not inherit exposure]
```
