// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// kubeImage is the image that kubernetes.md's manifest names.
const kubeImage = "ghcr.io/nfltr/nfltr"

var kubeImageRe = regexp.MustCompile(regexp.QuoteMeta(kubeImage) + `@sha256:[0-9a-f]{64}`)

// kubeManifest is the manifest the page tells its reader to save.
func kubeManifest(t *testing.T) string {
	t.Helper()
	return guideBlock(t, "kubernetes.md", "yaml", "kind: StatefulSet")
}

// TestKubernetesGuideShowsTheManifest: the page's manifest is
// deploy/kubernetes/nfltr.yaml, and names one image by digest.
func TestKubernetesGuideShowsTheManifest(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("../../../../../deploy/kubernetes/nfltr.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if m := kubeManifest(t); m != string(b) || len(kubeImageRe.FindAllString(m, -1)) != 1 || strings.Count(m, "ghcr.io/") != 1 {
		t.Fatal("web/docs/guides/kubernetes.md does not show deploy/kubernetes/nfltr.yaml as it is, with its one image by digest")
	}
}

// kubeCluster is a kind cluster on a network of its own, which the relay is
// on too; the machine of b that holds kubectl is its node. home has no
// route to it.
func kubeCluster(t *testing.T, b *boxes) *journeyMachine {
	t.Helper()
	net := b.id + "-kube"
	docker(t, "network", "create", net)
	t.Cleanup(func() {
		_ = exec.Command("docker", "network", "disconnect", "-f", net, b.id+"-relay").Run() // #nosec G204 -- the test's own network
		docker(t, "network", "rm", net)
	})
	docker(t, "network", "connect", "--alias", "relay", net, b.id+"-relay")
	node := b.id + "-control-plane"
	kind := func(args ...string) *exec.Cmd {
		c := exec.Command(os.Getenv("KIND"), append(args, "--name", b.id, "--kubeconfig", filepath.Join(b.dir, "kubeconfig"))...) // #nosec G204 G702 -- make's pinned kind
		c.Env = append(os.Environ(), "KIND_EXPERIMENTAL_DOCKER_NETWORK="+net)
		return c
	}
	t.Cleanup(func() {
		if t.Failed() {
			for _, l := range []string{"kubectl get all,pvc,events -A -o wide", "kubectl describe pod -n nfltr", "kubectl logs -n nfltr nfltr-0 -c join", "kubectl logs -n nfltr nfltr-0"} {
				out, _ := exec.Command("docker", "exec", node, "sh", "-c", l).CombinedOutput() // #nosec G204 -- the test's own node
				t.Logf("%s:\n%s", l, tail(string(out), 60))
			}
		}
		if out, err := kind("delete", "cluster").CombinedOutput(); err != nil {
			t.Errorf("kind delete cluster: %v\n%s", err, out)
		}
	})
	// kind's API certificate names 127.0.0.1; a real cluster's does not.
	writeFile(t, b.dir, "kind.yaml", `{kind: Cluster, apiVersion: kind.x-k8s.io/v1alpha4, kubeadmConfigPatchesJSON6902: [{group: kubeadm.k8s.io, version: v1beta4, kind: ClusterConfiguration, patch: '[{"op": "remove", "path": "/apiServer/certSANs/1"}]'}]}`)
	if out, err := kind("create", "cluster", "--config", filepath.Join(b.dir, "kind.yaml"), "--image", os.Getenv("KIND_NODE_IMAGE"), "--wait", "180s").CombinedOutput(); err != nil {
		t.Fatalf("kind create cluster: %v\n%s", err, out)
	}
	docker(t, "exec", node, "sh", "-c", "useradd -m me && install -d -o me /home/me/.kube && install -o me -m 600 /etc/kubernetes/admin.conf /home/me/.kube/config && chown me /etc/kubernetes/admin.conf") // the node's KUBECONFIG
	return &journeyMachine{name: "control-plane", home: boxHome}
}

// load builds dockerfile in dir and gives the image to the cluster's node
// as repo@<its digest>, as a pull from repo would.
func (b *boxes) load(t *testing.T, dockerfile, dir, repo string) (ref string) {
	t.Helper()
	tag := repo + ":" + b.id
	docker(t, "build", "-q", "-t", tag, "-f", dockerfile, dir)
	t.Cleanup(func() { docker(t, "rmi", "-f", tag) })
	tar := filepath.Join(t.TempDir(), "image.tar")
	docker(t, "save", "-o", tar, tag)
	f, err := os.Open(tar) // #nosec G304 -- the test's own file
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck
	node := b.id + "-control-plane"
	c := exec.Command("docker", "exec", "-i", node, "ctr", "-n", "k8s.io", "images", "import", "-") // #nosec G204 -- the test's own node
	c.Stdin = f
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("ctr images import: %v\n%s", err, out)
	}
	digest := regexp.MustCompile(`sha256:[0-9a-f]{64}`).FindString(docker(t, "exec", node, "ctr", "-n", "k8s.io", "images", "ls", "name=="+tag))
	ref = repo + "@" + digest
	docker(t, "exec", node, "ctr", "-n", "k8s.io", "images", "tag", tag, ref)
	return ref
}

// TestKubernetesGuide types the published guide kubernetes.md on a kind
// cluster and a clean machine outside it: join, reach the service, start
// again with no Secret, revoke, refused. The volume is one that takes the
// pod's fsGroup, as a cloud's disk does (kind's default one does not), and
// root owns it: what the pod may not do there fails here.
func TestKubernetesGuide(t *testing.T) {
	t.Parallel()
	if os.Getenv("NFLTR_KUBERNETES_GUIDE") != "1" || runtime.GOOS != "linux" {
		t.Skip("needs docker on Linux: make test-kubernetes-guide (NFLTR_KUBERNETES_GUIDE=1)")
	}
	b := newBoxes(t, "ana@example.com")
	j := &journey{t: t, r: &relay{bin: "nfltr"}, boxes: b}
	t.Cleanup(j.report)
	home := j.machine("home", "")
	node := kubeCluster(t, b)
	on := func(line string) string {
		return docker(t, "exec", b.id+"-"+node.name, "bash", "-euo", "pipefail", "-c", "export KUBECONFIG=/etc/kubernetes/admin.conf; "+line)
	}

	if err := os.Rename(filepath.Join(b.dir, "nfltr"), filepath.Join(b.dir, "nfltr-linux-"+runtime.GOARCH)); err != nil {
		t.Fatal(err)
	}
	image := b.load(t, "../../../../../deploy/kubernetes/Dockerfile", b.dir, kubeImage)
	standFile := filepath.Join(t.TempDir(), "Dockerfile")
	writeFile(t, filepath.Dir(standFile), filepath.Base(standFile), "FROM scratch\nCOPY stand /stand\nENTRYPOINT [\"/stand\"]\n")
	web := b.load(t, standFile, b.dir, "stand.example/stand")
	on("kubectl run web --image " + web + " --port 80 --expose -- web :80 'hello from the cluster'")
	on("mkdir -m 755 /var/lib/disk && kubectl create -f - <<Y\n" + `{apiVersion: v1, kind: PersistentVolume, metadata: {name: disk}, spec: {capacity: {storage: 1Gi}, accessModes: [ReadWriteOnce], storageClassName: disk, local: {path: /var/lib/disk},
 nodeAffinity: {required: {nodeSelectorTerms: [{matchExpressions: [{key: kubernetes.io/os, operator: Exists}]}]}}}}` + "\nY")
	save := func(manifest string) { // the reader's editor
		c := b.cmd(node, "sh", "-c", "cat >nfltr.yaml")
		c.Stdin = strings.NewReader(kubeImageRe.ReplaceAllString(manifest, image))
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("nfltr.yaml: %v\n%s", err, out)
		}
	}
	manifest := kubeManifest(t)

	const page = "kubernetes.md"
	g := j.guide(page, "kubernetes", map[string]string{"<the code>": `(?m)^(nfltr-join-v1\.\S+)\s*$`})
	if cmd := g.take("home"); cmd != "nfltr login" {
		t.Fatalf("the page starts with %s, want nfltr login", cmd)
	}
	j.boxOwner(home)
	g.run(home, "home")    // the code
	g.run(node, "kubectl") // the namespace, held to the strictest pod standard; its disk
	on("kubectl label namespace nfltr pod-security.kubernetes.io/enforce=restricted && kubectl create -f - <<Y\n" +
		`{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: data-nfltr-0, namespace: nfltr}, spec: {accessModes: [ReadWriteOnce], storageClassName: disk, resources: {requests: {storage: 100Mi}}}}` + "\nY")
	g.run(node, "kubectl") // the Secret
	save(manifest)
	g.run(node, "kubectl") // apply
	g.run(node, "kubectl") // ready
	g.run(node, "kubectl") // the Secret deleted
	forward := g.start(home, "home", `127\.0\.0\.1:8080`)
	curl := func(cmd string) string { // the reader's own client, on home
		out, _ := exec.Command("docker", "run", "--rm", "--network", "container:"+b.id+"-home", "--entrypoint", "bash", os.Getenv("KIND_NODE_IMAGE"), "-c", cmd).CombinedOutput() // #nosec G204 G702 -- the guide's own command
		return string(out)
	}
	get := g.line(home, "home")
	reaches := func(when string) {
		t.Helper()
		var out string
		for deadline := stalltest.NewDeadline(90 * time.Second); !deadline.Passed(); time.Sleep(time.Second) { //realclock: a real cluster
			if out = curl(get); out == "hello from the cluster\n" {
				return
			}
		}
		t.Fatalf("%s, %s on home got %q\n%s", when, get, out, tail(forward.output(), 20))
	}
	reaches("once joined")
	if out := curl("curl -sS -m 5 http://" + strings.TrimSpace(on("kubectl get service web -o jsonpath={.spec.clusterIP}")) + "/"); strings.Contains(out, "hello") {
		t.Fatalf("home reaches the service without nfltr:\n%s", out)
	}

	// The next start has no Secret, and the file one more service (the
	// page's kubectl section).
	api := guideBlock(t, page, "yaml", "kubernetes.default.svc:443")
	web80 := regexp.MustCompile(`(?m)^      web: .*\n`)
	if len(web80.FindAllString(manifest, -1)) != 1 || !strings.HasPrefix(api, "      api: ") {
		t.Fatal("the page's api line does not go beside the manifest's web line")
	}
	save(web80.ReplaceAllString(manifest, "${0}"+api))
	on("kubectl apply -n nfltr -f /home/me/nfltr.yaml")
	if out := on("kubectl get secret -n nfltr -o name"); strings.TrimSpace(out) != "" {
		t.Fatalf("secrets left in the namespace: %s", out)
	}
	was := on("kubectl get pod -n nfltr nfltr-0 -o jsonpath={.metadata.uid}")
	g.run(node, "kubectl") // the pod deleted
	on("until [ \"$(kubectl get pod -n nfltr nfltr-0 -o jsonpath={.metadata.uid})\" != " + was + " ]; do sleep 1; done 2>/dev/null; kubectl wait -n nfltr --for=condition=Ready pod/nfltr-0 --timeout=180s")
	if out := on("kubectl logs -n nfltr nfltr-0 -c join"); !strings.Contains(out, "already as cluster and stays in it") {
		t.Fatalf("the second start's join: %s", out)
	}
	reaches("after the restart")

	// kubectl on home, with the cluster's own credentials.
	copied := exec.Command("bash", "-euo", "pipefail", "-c", `docker exec "$0" tar -C / -ch usr/bin/kubectl home/me/.kube | docker exec -i "$1" tar -C / -x`, b.id+"-"+node.name, b.id+"-home") // #nosec G204 -- the test's own containers
	if out, err := copied.CombinedOutput(); err != nil {
		t.Fatalf("kubectl on home: %v\n%s", err, out)
	}
	apiForward := startProc(t, "forward api", b.cmd(home, "nfltr", "forward", "cluster/api", "--listen", "127.0.0.1:6443"))
	apiForward.waitFor(t, 60*time.Second, func(out string) bool { return strings.Contains(out, "127.0.0.1:6443") })
	k := j.guide(page, "kubernetes-api", nil)
	line := k.line(home, "home")
	if out, err := j.shell(home, line, false).CombinedOutput(); err != nil || !strings.Contains(string(out), node.name) {
		t.Fatalf("%s: %v\n%s%s", line, err, out, tail(apiForward.output(), 10))
	}
	noName := strings.Replace(line, " --tls-server-name kubernetes.default.svc", "", 1)
	if out, err := j.shell(home, noName, false).CombinedOutput(); noName == line || err == nil || !strings.Contains(string(out), "certificate") {
		t.Errorf("%s: %v, want the certificate refused, as the page says:\n%s", noName, err, out)
	}

	g.run(home, "home") // the revoke
	g.refused(home, "home")
	if out := curl(get); strings.Contains(out, "hello") {
		t.Errorf("the open forward reaches the service after the revoke: %s", out)
	}
	on("kubectl wait -n nfltr --for=condition=Ready=false pod/nfltr-0 --timeout=180s")
	if out := on("kubectl logs -n nfltr nfltr-0 || true; kubectl logs -n nfltr nfltr-0 --previous || true"); !strings.Contains(out, "the relay no longer accepts this machine") {
		t.Errorf("the revoked pod's log does not say so:\n%s", tail(out, 20))
	}
	g.run(node, "kubectl") // the namespace deleted
	g.done(17, 10*time.Minute)
}
