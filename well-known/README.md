# `.well-known/` — RFC 9116 vulnerability disclosure files

These files are intended to be served at the **root of**
`securityops.co` (not under the BTP project path) so that
security researchers and automated tools can discover the
project's vulnerability disclosure metadata.

## Deployment paths

| Local path in this repo                | Public URL                                          |
|----------------------------------------|-----------------------------------------------------|
| `well-known/security.txt`              | `https://securityops.co/.well-known/security.txt`   |
| `well-known/security.asc` (NOT in git) | `https://securityops.co/.well-known/security.asc`   |

The `.asc` file is your OpenPGP public key in ASCII-armoured form.
It is **not** stored in this repository (a public key for
signing security correspondence is a per-deployment artifact,
not source code).

## How to publish the OpenPGP key

```sh
# Export your public key (replace KEYID with your key fingerprint)
gpg --armor --export <KEYID> > security.asc

# Verify it is ASCII-armoured (starts with -----BEGIN PGP PUBLIC KEY BLOCK-----)
head -1 security.asc

# Upload to your web root, e.g. with rsync:
rsync -av security.asc your-server:/var/www/securityops.co/.well-known/security.asc

# Or, if you use a Docker volume for nginx:
docker cp security.asc nginx-securityops:/usr/share/nginx/html/.well-known/security.asc
```

## How to verify the deployed files

```sh
# security.txt is served as text/plain
curl -sI https://securityops.co/.well-known/security.txt \
    | grep -i content-type
# expected: content-type: text/plain; charset=utf-8

# security.asc is also text/plain (ASCII-armoured PGP)
curl -s https://securityops.co/.well-known/security.asc | head -5
# expected:
#   -----BEGIN PGP PUBLIC KEY BLOCK-----
#   Comment: ...
#   <base64 lines>
```

## Signing the `security.txt` file (optional but recommended)

RFC 9116 §2.3 recommends signing the `security.txt` file itself
with the same OpenPGP key for additional authenticity:

```sh
# Produces security.txt.asc — a cleartext-signed version
gpg --clearsign --output security.txt.signed security.txt
mv security.txt.signed security.txt
```

The signed file is still readable as plain text but carries an
OpenPGP signature block that researchers can verify against
your published key.

## Renewing before expiry

The `Expires:` field in `security.txt` is set to one year from
deployment. **Renew before that date** or the file will be
considered stale by RFC 9116 §5.3. To renew:

```sh
# Update the Expires date one year forward
sed -i 's|^Expires: .*|Expires: 2028-05-14T23:18:01.000Z|' security.txt

# Re-sign if signed
gpg --clearsign --output security.txt.signed security.txt
mv security.txt.signed security.txt

# Re-upload
```

A reminder one month before expiry is recommended; consider
adding a calendar entry or a CI cron job that checks the file's
Expires date.

## nginx snippet for serving `.well-known/`

Add to your `server { ... }` block for `securityops.co`:

```nginx
location ^~ /.well-known/ {
    root /var/www/securityops.co;
    default_type text/plain;
    add_header X-Content-Type-Options "nosniff" always;
    # Cache for 1 hour to allow quick rotation
    expires 1h;
}
```

The `^~` modifier ensures this location wins over regex matches
that might otherwise capture the URL.

## References

- **RFC 9116** — *A File Format to Aid in Security Vulnerability
  Disclosure*. https://www.rfc-editor.org/rfc/rfc9116
- **RFC 8615** — *Well-Known Uniform Resource Identifiers (URIs)*.
  https://www.rfc-editor.org/rfc/rfc8615
- **securitytxt.org** — community resources and validators.
  https://securitytxt.org/
