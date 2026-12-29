# certcheck

At this point it's pretty clear that I'll never remember the syntax for
`opensll` to show various information about a certificate.

## Installation

```
go install fcuny.net/certcheck@latest
```

## Usage

```
certcheck badssl.com

certcheck go run . -domain badssl.com -port 443 -format long

certcheck -domain self-signed.badssl.com -insecure -format long

certcheck -domain badssl.com -timeout 5s

certcheck -domain badssl.com -warn-days 14

certcheck -domain badssl.com -format json

certcheck -domain badssl.com -fail-p256-ca
```

`-format` accepts `short` (default), `long`, or `json`. The `json` format
prints a `CertificateInfo` document to stdout, useful for scripting instead
of parsing the text output.

`long` and `json` also list the certificate chains, with the key type and
expiry of each certificate. There can be several verified chains when CAs are
cross-signed. With `-insecure`, the list shows the certificates the server
sent, which usually leave out the root.

`-warn-days N` (default `0`, disabled) makes certcheck exit with status `2`
instead of `0` when the certificate's remaining validity is `N` days or
fewer (including already expired). Status `1` is still reserved for hard
errors such as connection or parsing failures.

`-fail-p256-ca` makes certcheck exit with status `2` and name the CAs on
stderr when every verified chain has a CA with an ECDSA P-256 key. Chrome
[plans to stop trusting these chains][chrome-p256] on March 15, 2027. The key
of the site's own certificate does not matter. The check ignores the date,
because a certificate that expires before then can still be renewed from the
same CA. A few limits:

- Chrome exempts private CAs, but certcheck cannot tell them apart from public
  ones, so the check fails for them too.
- If a server has both an RSA and an ECDSA certificate, certcheck only sees the
  one it negotiates.
- It cannot be combined with `-insecure`, which verifies no chain.

[chrome-p256]: https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o

`-version` prints the version and the Go toolchain the binary was built
with, for example `certcheck v0.1.0 built with go1.27.3`. A build from a
checkout shows the commit instead, with `+dirty` if it had uncommitted
changes. The Go version matters because certificate trust fixes ship in the
toolchain, so an older binary may lack them until it is rebuilt.

## Notes

Could the same be achieved with a wrapper around `openssl` ? yes.

## License

BSD 3-Clause, see [LICENSE](LICENSE).
