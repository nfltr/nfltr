# Trying an inbox in a bucket

One bucket at one provider, a key that can do nothing else, a trial of about
15 minutes, and how to remove everything. What the inbox does with a bucket is
in the [user guide](../../web/docs/guides/send-files-and-messages.md#bucket).

**No test of nfltr has run against Amazon S3, Cloudflare R2 or Hetzner.** Only
MinIO is proven ([below](#proven-with-minio-only)). Use a bucket of its own with
nothing else in it, and files that you can lose. The provider can read them.

You need the `aws` command (`brew install awscli`) and a machine that is in your
organisation. The inbox reads the `[default]` keys in `~/.aws/credentials`: when
that file has a `[default]` for something else, use another machine or another
account on it.

Choose a name that nobody has, and use the same shell for all steps:

```bash
BUCKET=nfltr-trial-$(openssl rand -hex 4)
```

## 1. The bucket and its key

The key needs six rights: `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject`,
`s3:AbortMultipartUpload` on the files, `s3:ListBucket` and
`s3:ListBucketMultipartUploads` on the bucket. It needs none to make or delete
buckets.

### Cloudflare R2

```bash
npx wrangler login
npx wrangler r2 bucket create "$BUCKET"
```

In the dashboard: **R2 object storage**, **Overview**, **Manage** beside **API
Tokens**, **Create Account API token**. Permission **Object Read & Write**, for
this one bucket. R2 has no narrower choice that can write. Copy the access key
id, the secret (shown once) and the endpoint.

```bash
ENDPOINT=https://YOUR_ACCOUNT_ID.r2.cloudflarestorage.com    # a bucket in the EU jurisdiction: YOUR_ACCOUNT_ID.eu.r2...
REGION=auto
```

### Hetzner

A key opens every bucket of its own project, so take two projects: one for the
bucket, one for the inbox's key. In the Hetzner Console, make both, and in each
**Object Storage**, **S3 credentials**. Note the number of the key's project (it
is in the address of its page).

```bash
REGION=YOUR_LOCATION    # the short name of the location that the console shows
ENDPOINT=https://$REGION.your-objectstorage.com
aws configure --profile trial-admin             # the key of the BUCKET's project
aws s3 mb "s3://$BUCKET" --profile trial-admin --region "$REGION" --endpoint-url "$ENDPOINT"
WHO=arn:aws:iam:::user/pKEY_PROJECT_ID:INBOX_ACCESS_KEY_ID    # the key of the OTHER project
cat > policy.json <<EOF
{"Version": "2012-10-17", "Statement": [
  {"Effect": "Allow", "Principal": {"AWS": "$WHO"},
   "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload"],
   "Resource": "arn:aws:s3:::$BUCKET/inbox/*"},
  {"Effect": "Allow", "Principal": {"AWS": "$WHO"},
   "Action": ["s3:ListBucket", "s3:ListBucketMultipartUploads"],
   "Resource": "arn:aws:s3:::$BUCKET"}]}
EOF
aws s3api put-bucket-policy --bucket "$BUCKET" --policy file://policy.json --profile trial-admin --region "$REGION" --endpoint-url "$ENDPOINT"
```

Hetzner's own example allows `s3:*`. If step 2 says that the key may not use the
bucket, try that in both places, and note it: it is one of the things to learn.

### Amazon S3

With a key of yours that may manage S3 and IAM, as the profile `trial-admin`:

```bash
REGION=eu-central-1
aws configure --profile trial-admin
aws s3 mb "s3://$BUCKET" --profile trial-admin --region "$REGION"
cat > policy.json <<EOF
{"Version": "2012-10-17", "Statement": [
  {"Effect": "Allow",
   "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload"],
   "Resource": "arn:aws:s3:::$BUCKET/inbox/*"},
  {"Effect": "Allow",
   "Action": ["s3:ListBucket", "s3:ListBucketMultipartUploads"],
   "Resource": "arn:aws:s3:::$BUCKET"}]}
EOF
aws iam create-user --user-name "$BUCKET" --profile trial-admin
aws iam put-user-policy --user-name "$BUCKET" --policy-name inbox --policy-document file://policy.json --profile trial-admin
aws iam create-access-key --user-name "$BUCKET" --profile trial-admin    # prints the inbox's key, once
```

Do not add an `s3:prefix` condition to `s3:ListBucket`: Amazon then answers 403,
not 404, for a file that is gone, and the inbox cannot tell the two apart.

## 2. Turn the inbox on

On the machine that receives:

```bash
mkdir -p ~/.aws && (umask 077 && cat >> ~/.aws/credentials)    # paste the four lines, then Ctrl+D
[default]
aws_access_key_id = INBOX_ACCESS_KEY_ID
aws_secret_access_key = INBOX_SECRET
region = REGION
```

```bash
nfltr inbox on --links --store "s3://$BUCKET/inbox" --endpoint "$ENDPOINT"    # Amazon: without --endpoint
```

It writes, reads, lists and deletes a small file and begins and gives up an
upload, so a right that is missing shows here.

## 3. The trial

`nas` is the machine from step 2. The first four lines run on another machine of
your organisation, the others on `nas`.

```bash
head -c 1000000000 /dev/urandom > big.bin
nfltr cp big.bin nas/inbox --link          # stop it half way with Ctrl+C, run it again: it goes on
nfltr cp notes.txt nas/inbox --link --once # open the link in a browser: through nas
nfltr cp notes.txt nas/inbox --code        # enter the code on a phone
nfltr inbox                                # on nas: the items, their folders, their links
nfltr inbox send 1 laptop                  # on nas: to another machine whose inbox is on
nfltr inbox link friend                    # on nas: a link for somebody outside to send with
```

1. The link of `big.bin` comes straight from the bucket. Switch `nas` off (or
   `nfltr daemon uninstall`; `install` brings it back) and open the link in a
   browser: it downloads as `big.bin`. With `nas` on again, `nfltr inbox send 1
   --link-from machine` makes one through `nas`: during that download switch the
   network off for a minute, and on again: it goes on.
2. Compare: `shasum -a 256` of the download and of `big.bin`.
3. Take the key's rights away (R2: roll the token; Hetzner: `aws s3api
   delete-bucket-policy`; Amazon: `aws iam delete-user-policy`) and send again.
   The link straight from the bucket is refused too now: its key may not read.
   The sender reads that the machine cannot save files at the moment, `nfltr
   inbox` on `nas` says why. Give them back, run the same `nfltr cp`: it goes on.
4. End the link straight from the bucket: `nfltr inbox revoke 1 --rename` on `nas`,
   then open it once more: the storage answers with an error.
5. Look for leftovers of stopped uploads, with the inbox's key. After a finished
   trial there are none:

```bash
aws s3 ls "s3://$BUCKET/inbox/" --recursive --region "$REGION" ${ENDPOINT:+--endpoint-url "$ENDPOINT"}
aws s3api list-multipart-uploads --bucket "$BUCKET" --region "$REGION" ${ENDPOINT:+--endpoint-url "$ENDPOINT"}
```

If something fails, keep what the command printed, `nfltr inbox --json` and the
service's log (`nfltr daemon status` names it). The keys are in none of them.

## 4. Remove everything

On `nas`, first end what is out, then stop using the bucket:

```bash
nfltr inbox                         # its items and links
nfltr inbox revoke 1                # for each item with a link or a code; --rename for one straight from the bucket
nfltr inbox grants                  # links for others to send with; nfltr inbox revoke ends them too
nfltr inbox on --links=false --dir ~/Downloads/nfltr    # or: nfltr inbox off
```

Then take the four lines out of `~/.aws/credentials`, and at the provider:

```bash
# Cloudflare R2: before you take the lines out
aws s3 rm "s3://$BUCKET" --recursive --region auto --endpoint-url "$ENDPOINT"
npx wrangler r2 bucket delete "$BUCKET"     # then delete the token in the dashboard
```

```bash
# Hetzner (then delete both S3 credentials and the two projects in the console)
aws s3 rb "s3://$BUCKET" --force --profile trial-admin --region "$REGION" --endpoint-url "$ENDPOINT"
```

```bash
# Amazon S3
aws s3 rb "s3://$BUCKET" --force --profile trial-admin --region "$REGION"
aws iam list-access-keys --user-name "$BUCKET" --profile trial-admin       # names the key
aws iam delete-access-key --user-name "$BUCKET" --access-key-id INBOX_ACCESS_KEY_ID --profile trial-admin
aws iam delete-user-policy --user-name "$BUCKET" --policy-name inbox --profile trial-admin
aws iam delete-user --user-name "$BUCKET" --profile trial-admin
```

Last, `rm policy.json big.bin`, and take `[trial-admin]` out of
`~/.aws/credentials` and `~/.aws/config`; delete that key too if you made it for
this.

## Proven with MinIO only

`scripts/test-inbox-minio.sh` proves these on MinIO. At a real provider each is
an assumption until somebody has tried it:

- the six rights are enough, and `nfltr inbox on` notices when one is missing;
- parts of 8 MiB sent again under the same number, an upload completed after a
  restart, one that was given up leaving no part;
- the upload list asked by the whole name of a file, which is how an upload that
  was begun and not noted is found;
- reads by range with `If-Match`, so a file that was replaced is refused;
- a signed link: that it gives one file to anybody, under its name and as a
  download, and nothing else; that it ends after 7 days; the rename that ends one;
- names with spaces and other scripts in the address and in the signature;
- keys from the credentials file. Keys from a role at Amazon, and temporary
  ones, are proven only against a server of the test's own;
- the errors of a full store, a wrong region, too many requests, and a complete
  that fails inside a good answer: only against the store in the tests' process;
- speed and memory over a real distance: 4 senders at once stay under 256 MiB
  with a store on the same machine.
