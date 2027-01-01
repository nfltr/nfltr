// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package s3

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/ec2rolecreds"
	"github.com/aws/aws-sdk-go-v2/credentials/endpointcreds"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
)

// ErrNoKeys: none of the standard places has keys.
var ErrNoKeys = errors.New("no keys for the bucket")

// keys are looked for where every S3 tool looks: the environment, the shared
// credentials file (and ~/.aws/config, for keys and the region), a container's
// role, the instance's role. from names the place, for the owner; nothing of a
// key is ever in it, nor in an error.
type keys struct {
	aws.Credentials
	from   string
	region string // "": not said
}

// roles asks the machine's own services, never through a proxy.
var roles = &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{}}

func findKeys(ctx context.Context) (keys, error) {
	region := or(os.Getenv("AWS_REGION"), os.Getenv("AWS_DEFAULT_REGION"))
	if id, secret := os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY"); id != "" && secret != "" {
		return keys{aws.Credentials{AccessKeyID: id, SecretAccessKey: secret, SessionToken: os.Getenv("AWS_SESSION_TOKEN")}, "the environment", region}, nil
	}
	profile := or(os.Getenv("AWS_PROFILE"), "default")
	home, _ := os.UserHomeDir()
	creds := or(os.Getenv("AWS_SHARED_CREDENTIALS_FILE"), filepath.Join(home, ".aws", "credentials"))
	config := or(os.Getenv("AWS_CONFIG_FILE"), filepath.Join(home, ".aws", "config"))
	section := "profile " + profile
	if profile == "default" {
		section = profile
	}
	conf, err := readProfile(config, section)
	if err != nil {
		return keys{}, err
	}
	region = or(region, conf["region"])
	cred, err := readProfile(creds, profile)
	if err != nil {
		return keys{}, err
	}
	for _, f := range []struct {
		name string
		kv   map[string]string
	}{{creds, cred}, {config, conf}} {
		if id, secret := f.kv["aws_access_key_id"], f.kv["aws_secret_access_key"]; id != "" && secret != "" {
			return keys{aws.Credentials{AccessKeyID: id, SecretAccessKey: secret, SessionToken: f.kv["aws_session_token"]}, f.name, or(region, f.kv["region"])}, nil
		}
	}
	if os.Getenv("AWS_PROFILE") != "" { // a profile was asked for by name: no other keys instead
		return keys{}, fmt.Errorf("%w: the profile %q (AWS_PROFILE) has no aws_access_key_id and aws_secret_access_key in %s", ErrNoKeys, profile, creds)
	}
	if at, err := containerRole(); err != nil {
		return keys{}, err
	} else if at != "" {
		c, err := endpointcreds.New(at, func(o *endpointcreds.Options) {
			o.HTTPClient = roles
			o.AuthorizationToken = os.Getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN")
			if f := os.Getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"); f != "" {
				o.AuthorizationTokenProvider = endpointcreds.TokenProviderFunc(func() (string, error) {
					b, err := os.ReadFile(f) // #nosec G304 G703 -- the platform's own setting names it
					return strings.TrimSpace(string(b)), err
				})
			}
		}).Retrieve(ctx)
		if err != nil {
			return keys{}, fmt.Errorf("%w: the container's role gave none", ErrNoKeys)
		}
		return keys{c, "the container's role", region}, nil
	}
	ctx, stop := context.WithTimeout(ctx, 6*time.Second)
	defer stop()
	client := imds.New(imds.Options{HTTPClient: roles, Endpoint: os.Getenv("AWS_EC2_METADATA_SERVICE_ENDPOINT")})
	if strings.EqualFold(os.Getenv("AWS_EC2_METADATA_DISABLED"), "true") {
		return keys{}, ErrNoKeys
	}
	c, err := ec2rolecreds.New(func(o *ec2rolecreds.Options) { o.Client = client }).Retrieve(ctx)
	if err != nil {
		return keys{}, ErrNoKeys
	}
	if region == "" {
		if r, err := client.GetRegion(ctx, nil); err == nil {
			region = r.Region
		}
	}
	return keys{c, "the instance's role", region}, nil
}

// containerRole is the URL that gives a container's keys (ECS, EKS), "" when
// there is none. Its answer is trusted with nothing but keys, and a token goes
// there: over plain HTTP only to this machine and the platforms' own addresses.
func containerRole() (string, error) {
	if p := os.Getenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"); p != "" {
		return "http://169.254.170.2" + p, nil
	}
	full := os.Getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI")
	if full == "" {
		return "", nil
	}
	u, err := url.Parse(full)
	if err != nil {
		return "", fmt.Errorf("%w: AWS_CONTAINER_CREDENTIALS_FULL_URI is no URL", ErrNoKeys)
	}
	ip, _ := netip.ParseAddr(u.Hostname())
	switch {
	case u.Scheme == "https", u.Hostname() == "localhost", ip.IsLoopback(),
		ip == netip.MustParseAddr("169.254.170.2"), ip == netip.MustParseAddr("169.254.170.23"), ip == netip.MustParseAddr("fd00:ec2::23"):
		return full, nil
	}
	return "", fmt.Errorf("%w: AWS_CONTAINER_CREDENTIALS_FULL_URI wants https, or this machine", ErrNoKeys)
}

// readProfile is a section of an INI file as the AWS tools write it; no file
// or no section is an empty one.
func readProfile(name, section string) (map[string]string, error) {
	f, err := os.Open(name) // #nosec G304 G703 -- the owner's own setting names it
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoKeys, err)
	}
	defer f.Close() //nolint:errcheck
	out, in := map[string]string{}, false
	for sc := bufio.NewScanner(f); sc.Scan(); {
		raw := sc.Text()
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			head, _, _ := strings.Cut(line[1:], "]")
			in = strings.Join(strings.Fields(head), " ") == section
			continue
		}
		if !in || raw[0] == ' ' || raw[0] == '\t' { // indented: a nested setting
			continue
		}
		k, v, _ := strings.Cut(line, "=")
		v = strings.TrimSpace(v)
		if i := strings.Index(v, " #"); i >= 0 {
			v = strings.TrimSpace(v[:i])
		}
		out[strings.ToLower(strings.TrimSpace(k))] = v
	}
	return out, nil
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// dialer reaches a store.
var dialer = &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
