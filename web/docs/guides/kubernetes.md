---
title: Reach a Service in a Kubernetes Cluster
head_title: Reach a Service in a Kubernetes Cluster — NFLTR Tutorial
description: "Tutorial: run nfltr as one pod in a Kubernetes cluster and reach one service of the cluster from outside, with no ingress, no open port and no rights in the cluster. Join with a single-use code from a Secret, restart without it, and revoke."
section: Tutorials
lead: "One pod runs nfltr and shares one service of the cluster. You reach it from your laptop by name. The cluster opens no port, and the pod has no rights in the cluster."
---

***

## What you need {#need}

- **Your computer, `home`,** with `nfltr` [installed](/docs/guides/00-getting-started).
- **`kubectl`** for the cluster, with the right to create a namespace.
- **A service in the cluster.** Here it is `web` in the namespace `default`, on port 80.
- **A way out.** The pod makes outbound TCP connections to `nfltr.xyz:443`. Nothing connects in.

The pod is one machine of your [organisation](/docs/guides/organisations), with the name `cluster`.

## 1. Make a code for the cluster {#code}

On `home`, sign in. If `home` is in an organisation already, skip this command:

```bash {run skip="needs a relay account" demo="kubernetes home"}
$ nfltr login
```

Then make the code. It works once, for 15 minutes:

```bash {run skip="needs a relay account" demo="kubernetes home"}
$ nfltr machines add cluster
```

## 2. Start the pod {#start}

Put the code in a Secret. The code goes nowhere else, and into no file:

```bash {run skip="needs a cluster" demo="kubernetes kubectl"}
$ kubectl create namespace nfltr
$ kubectl create secret generic nfltr-join -n nfltr --from-literal=code=<the code>
```

Save this as `nfltr.yaml`. Change one line, `web:`, to the name, port and DNS name of your service:

```yaml
apiVersion: v1
kind: ConfigMap
metadata: { name: nfltr }
data:
  nfltr.yaml: |
    agent: cluster # this machine's name: nfltr machines add cluster
    services:
      web: { tcp: 80, forward: "web.default.svc.cluster.local:80", e2ee: true }
---
apiVersion: apps/v1
kind: StatefulSet
metadata: { name: nfltr }
spec:
  serviceName: nfltr
  replicas: 1 # one pod is one machine: never more
  selector: { matchLabels: { app: nfltr } }
  template:
    metadata: { labels: { app: nfltr } }
    spec:
      automountServiceAccountToken: false
      enableServiceLinks: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532
        fsGroupChangePolicy: OnRootMismatch # nfltr refuses a key its group can read
        seccompProfile: { type: RuntimeDefault }
      initContainers:
        - name: join # joins once; with the Secret deleted it changes nothing
          image: &image ghcr.io/nfltr/nfltr@sha256:c87b195027cb270b74f16fba285f4b133b1a6d9264e29b47e079c48c8660d9a6
          args: [join, --code-file, /join/code]
          securityContext: &locked
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: { drop: [ALL] }
          resources: &small
            requests: { cpu: 10m, memory: 64Mi }
            limits: { cpu: 500m, memory: 256Mi }
          volumeMounts:
            - { name: data, mountPath: /data }
            - { name: join, mountPath: /join, readOnly: true }
      containers:
        - name: nfltr
          image: *image
          args: [up, -c, /config/nfltr.yaml]
          securityContext: *locked
          resources: *small
          readinessProbe: # the relay answers and accepts this machine
            exec: { command: [nfltr, status, --quiet] }
            periodSeconds: 30
            timeoutSeconds: 10
          volumeMounts:
            - { name: data, mountPath: /data }
            - { name: config, mountPath: /config, readOnly: true }
      volumes:
        - { name: config, configMap: { name: nfltr } }
        - { name: join, secret: { secretName: nfltr-join, optional: true, defaultMode: 0440 } }
  volumeClaimTemplates:
    - metadata: { name: data }
      spec:
        accessModes: [ReadWriteOnce]
        resources: { requests: { storage: 100Mi } }
```

Start it, and wait until it is ready:

```bash {run skip="needs a cluster" demo="kubernetes kubectl"}
$ kubectl apply -n nfltr -f nfltr.yaml
$ kubectl rollout status -n nfltr statefulset/nfltr --timeout=5m
```

The pod has joined. Delete the Secret:

```bash {run skip="needs a cluster" demo="kubernetes kubectl"}
$ kubectl delete secret -n nfltr nfltr-join
```

If the pod does not become ready, `kubectl logs -n nfltr nfltr-0 -c join` says why it did not join, and `kubectl logs -n nfltr nfltr-0` what it does since. If the code ran out, make a new one, delete the Secret and create it again; the pod tries again by itself.

## 3. Reach the service from outside {#reach}

On `home`:

```bash {run skip="needs a relay account" demo="kubernetes home"}
$ nfltr forward cluster/web --listen 127.0.0.1:8080
```

Leave it running. In a second terminal:

```bash {run skip="needs a relay account" demo="kubernetes home"}
$ curl -s http://127.0.0.1:8080/
```

A new organisation lets each of its machines use each service. If yours has rules, allow this one: `nfltr access allow home cluster/web`.

## 4. Restart it {#restart}

The pod's identity is on its volume, so it comes back under its name with no code:

```bash {run skip="needs a cluster" demo="kubernetes kubectl"}
$ kubectl delete pod -n nfltr nfltr-0
```

A pod that lost its volume cannot come back as `cluster`: revoke `cluster`, and add a machine with a new name.

To change the service, edit `nfltr.yaml`, run `kubectl apply` again, and delete the pod: nfltr reads the file when it starts.

## 5. Revoke it {#revoke}

On `home`:

```bash {run skip="needs a relay account" demo="kubernetes home"}
$ nfltr machines revoke cluster
```

From then on nobody reaches the service through this machine:

```bash {run skip="needs a relay account" demo="kubernetes home"}
$ nfltr pipe cluster/web
nfltr: not_found: cluster/web: no machine of your account and no group of your organisation is named cluster ...
```

nfltr in the pod ends too, and says so in its log. Remove the pod and its volume:

```bash {run skip="needs a cluster" demo="kubernetes kubectl"}
$ kubectl delete namespace nfltr
```

## What this protects, and what it does not {#limits}

- **Who can read the volume or run a command in the pod is that machine.** This includes everybody who may `kubectl exec` in the namespace `nfltr`, or read its volumes. The remedy is [step 5](#revoke): revoke the machine, then add one with a new name.
- **The pod can reach the whole cluster network.** The list in `nfltr.yaml` is the limit on what others reach through it. List only what you share. If your cluster enforces NetworkPolicies, add one that lets this pod reach only the cluster's DNS, your service and the relay.
- **The last step is ordinary cluster traffic.** The session is end-to-end encrypted from your computer to the pod. From the pod to the service it is what the service speaks, plain HTTP here.
- **The pod has no rights in the cluster.** It has no service account token.

## The Kubernetes API through it {#kubectl}

The API server is a service of the cluster too, `kubernetes.default.svc:443`. Share it only if you mean to:

```yaml
      api: { tcp: 443, forward: "kubernetes.default.svc:443", e2ee: true }
```

The API server's certificate does not name `127.0.0.1`, so `kubectl` needs the name to check. With `nfltr forward cluster/api --listen 127.0.0.1:6443` running, and your usual credentials for the cluster:

```bash {run skip="needs a cluster" demo="kubernetes-api home"}
$ kubectl --server https://127.0.0.1:6443 --tls-server-name kubernetes.default.svc get nodes
```

nfltr gives no rights here: the API server still asks for your credentials.

## Next {#next}

- [Organisations](/docs/guides/organisations): rules, groups, and access for a limited time.
- [Your software in your customers' networks](/docs/guides/your-software-in-customer-networks): when the cluster is a customer's.
- [Agents in many networks](/docs/guides/agents-in-many-networks#kubernetes): several clusters or sites.
