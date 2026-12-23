# OpenTofu provider for ASUS routers

Declares the DHCP reservations of an ASUS router through its own web interface on the LAN, with no cloud service or ASUS
account. Tested on the RT-BE58U, firmware `3.0.0.6.102_40338`; ASUS doesn't document this API, so other firmware may differ.
How the homelab uses it: [the router](../README.md).

ASUSWRT has no supported API for reservations, so the provider follows the router's pages: it signs in with the `3.0.0.6`
challenge flow (`/get_Nonce.cgi`, `/login_v2.cgi` with the SHA-256 of `user:nonce:password:cnonce`), reads
`dhcp_staticlist` through `/appGet.cgi`, writes the whole list through `/applyapp.cgi` with `rc_service=restart_dnsmasq`,
reads it back and fails if the router doesn't hold what was sent, and logs out after each operation (one administrator
session at a time).

## Build

Needs [OpenTofu](https://opentofu.org/) 1.10+ and Go 1.27.5+: `go build -o bin/terraform-provider-asus_v0.1.0 .`, then point `~/.tofurc` at it with `provider_installation { dev_overrides { "registry.terraform.io/eduvhc/asus" = "/absolute/path/to/bin" } direct {} }` (it isn't published).

## Usage

```hcl
terraform {
  required_providers {
    asus = {
      source  = "registry.terraform.io/eduvhc/asus"
      version = "0.1.0"
    }
  }
}

provider "asus" {
  url      = "https://192.168.1.1:8443"
  lan_cidr = "192.168.1.0/24"
}

resource "asus_dhcp_reservations" "lan" {
  reservations = {
    iphone = { mac = "AA:BB:CC:DD:EE:01", ip = "192.168.1.101" }
    laptop = { mac = "AA:BB:CC:DD:EE:02", ip = "192.168.1.102", dns = "192.168.1.53" }
  }
}
```

Credentials come only from `ASUS_ROUTER_USER` and `ASUS_ROUTER_PASSWORD` in the environment, never the state.

| Provider argument | Required | Description |
| --- | --- | --- |
| `url` | Yes | The router's web interface, such as `https://192.168.1.1:8443` |
| `lan_cidr` | Yes | The LAN's IPv4 network; reservations must be usable host addresses inside it |
| `tls_fingerprint` | One of the two | SHA-256 of the router's certificate (`openssl x509 -noout -fingerprint -sha256`); any other is refused |
| `tls_insecure` | One of the two | `true` skips the certificate check when no fingerprint is set |
| `max_removals` | No | Reservations an apply may remove. Default 0: an apply removing more stops and names them |

## Resource: `asus_dhcp_reservations`

The router holds one list, so the resource owns all of it: entries not declared are removed. Removing the resource leaves
the router as it is. `reservations` is a map keyed by device name:

| Attribute | Required | Description |
| --- | --- | --- |
| `mac` | Yes | Upper-case MAC, such as `AA:BB:CC:DD:EE:FF` |
| `ip` | Yes | Usable host address inside `lan_cidr` (not network or broadcast) |
| `dns` | No | IPv4 DNS server for this device; omitted or empty means the router's normal DHCP DNS |

Validation: a name starts with a letter or digit then letters, digits, `_` or `-`, 2 to 32 characters; at most 64
reservations; no duplicate MAC or IP. Devices take their new address when they renew their lease or reconnect.

## Data source: `asus_clients`

Every device the router has seen, online or not, ordered by MAC, read only. `available` is `false` (with a warning and no
`clients`) when the router doesn't answer, for example because a browser holds its one session; a read never fails a plan, so
test `available` first.

| Attribute | Description |
| --- | --- |
| `mac`, `ip`, `hostname`, `vendor`, `online`, `wired` | What the router reports (`vendor` resolved from the MAC) |
| `name` | The name given in the router, else the host name |
| `private_address` | `true` when the MAC is locally administered (private Wi-Fi address) |
| `kind` | `watch`, `phone`, `tablet`, `computer`, `console`, `tv`, `camera`, `printer`, `robot`, `guest`, `smart-home`, `apple` or `unknown`, from the host name then the maker |
| `section` | `personal`, `media`, `cameras`, `lights` or `appliances`; empty when a person has to decide |
| `suggested_name` | A name that passes validation, from the name and the last four MAC digits |

## Limitations

Only the main list (`dhcp_staticlist`) is managed, not SDN or guest networks. Applying restarts dnsmasq, which can briefly interrupt DHCP and DNS. The certificate is self-signed: pin it, and never expose the router's administration to the internet. A signed-in browser tab locks the provider out. Not affiliated with ASUS; [MIT](LICENSE).

## Development

`go test ./...` and `go vet ./...` run against a fake router. `main.go`, `provider.go`, `resource.go`, `dhcp_settings.go` and `clients.go` are the Terraform layer (schemas and plan logic); `internal/router/` is the client (sign-in, pinning, the session lock, lists, validation, decoder, `testdata/` with a sanitized device list) and knows nothing about Terraform.
