# OpenTofu/Terraform provider for ASUS routers

An OpenTofu/Terraform provider that declares the DHCP manual assignments (reservations) of an ASUS router. It talks to the router's own web interface on the LAN, with no cloud service or ASUS account.

> **Status:** early. Tested against the ASUS RT-BE58U on firmware `3.0.0.6.102_40338`. ASUS does not document this web API, so another firmware version may change it.

## What it does

ASUSWRT has no supported API for DHCP reservations. This provider follows the router's own pages and handlers:

- Signs in with the `3.0.0.6` challenge flow: `POST /get_Nonce.cgi`, then `POST /login_v2.cgi` with the SHA-256 of `user:nonce:password:cnonce`, storing the `asus_s_token` cookie.
- Reads reservations through `GET /appGet.cgi?hook=nvram_char_to_ascii(dhcp_staticlist,dhcp_staticlist)` and decodes the percent-encoded `<MAC>IP>DNS>HOSTNAME` records.
- Writes the complete list through `POST /applyapp.cgi` with a URL-encoded JSON body and `rc_service=restart_dnsmasq`.
- Reads the list back after applying and fails if the router does not hold what was sent.
- Logs out when each operation finishes, because the router allows one administrator session.

## Requirements

- [OpenTofu](https://opentofu.org/) 1.10 or newer.
- Go 1.27.5 or newer to build from source.
- A router reachable on the LAN and an administrator account for its web interface.

## Build

```bash
mkdir -p bin
go build -o bin/terraform-provider-asus_v0.1.0 .
```

For local development, point OpenTofu at the built binary with a `dev_overrides` block in `~/.tofurc`:

```hcl
provider_installation {
  dev_overrides {
    "registry.terraform.io/eduvhc/asus" = "/absolute/path/to/bin"
  }
  direct {}
}
```

## Usage

The provider is not yet published in a public registry. Build it from source and use the `dev_overrides` block above; once a registry release is available, the same configuration installs normally with `tofu init`.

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
    iphone = {
      mac = "AA:BB:CC:DD:EE:01"
      ip  = "192.168.1.101"
    }
    laptop = {
      mac = "AA:BB:CC:DD:EE:02"
      ip  = "192.168.1.102"
      dns = "192.168.1.53"
    }
  }
}
```

Provide the router's administrator credentials through the environment:

```bash
export ASUS_ROUTER_USER=admin
export ASUS_ROUTER_PASSWORD=your-router-password

tofu plan
tofu apply
```

## Provider configuration

| Argument | Required | Description |
| --- | --- | --- |
| `url` | Yes | Base URL of the router's web interface, such as `https://192.168.1.1:8443`. |
| `lan_cidr` | Yes | IPv4 network of the LAN, such as `192.168.1.0/24`. Reservations must be usable host addresses inside it. |
| `tls_fingerprint` | One of the two | SHA-256 fingerprint of the router's own certificate, as printed by `openssl x509 -noout -fingerprint -sha256`. Any other certificate is refused. |
| `tls_insecure` | One of the two | `true` skips the certificate check when no fingerprint is set. |
| `max_removals` | No | How many reservations an apply may remove from the router. Default 0: an apply that would remove more stops and names them. |

`ASUS_ROUTER_USER` and `ASUS_ROUTER_PASSWORD` are the only supported credential inputs. They are read from the environment and are not stored in OpenTofu state.

## Resource: `asus_dhcp_reservations`

The router holds one reservation list, so this resource owns all of it. Declaring the resource makes the router match `reservations` exactly: entries not declared are removed. Removing the resource leaves the router as it is.

### `reservations`

A map keyed by device name. Each value has:

| Attribute | Required | Description |
| --- | --- | --- |
| `mac` | Yes | Upper-case MAC address, such as `AA:BB:CC:DD:EE:FF`. |
| `ip` | Yes | Usable host address inside the provider's `lan_cidr`. Network and broadcast addresses are rejected. |
| `dns` | No | IPv4 DNS server for this device. Omitted or empty means the router's normal DHCP DNS. |

Validation before a plan checks:

- Hostname: starts with a letter or digit, then letters, digits, `_` or `-`; at least 2 and at most 32 characters.
- At most 64 reservations.
- No duplicate MAC address or IP address.
- No value is kept from the router outside the declared configuration. An omitted `dns` is written as empty.

Devices receive their new address when they renew their lease or reconnect, which can take up to the router's lease time.

## Data source: `asus_clients`

Every device the router has seen, online or not, ordered by MAC address, read only. Besides the router's own fields it decodes each one:

| Attribute | Description |
| --- | --- |
| `available` | Whether the router answered; see below. |
| `mac`, `ip`, `hostname`, `vendor`, `online`, `wired` | What the router reports. `vendor` is the maker the router resolved from the MAC address. |
| `name` | The name given in the router, or the host name when none was given. |
| `private_address` | `true` when the MAC is locally administered, which phones, tablets and watches use as a private Wi-Fi address. |
| `kind` | `watch`, `phone`, `tablet`, `computer`, `console`, `tv`, `camera`, `printer`, `robot`, `guest`, `smart-home`, `apple` or `unknown`, from the host name first and the maker second. |
| `section` | Where that kind belongs in a household layout: `personal`, `media`, `cameras`, `lights` or `appliances`. Empty when a person has to decide, for example a TP-Link device that may be a plug or a camera. |
| `suggested_name` | A name that passes reservation validation, from the name and the last four digits of the MAC address. |

`available` is `false`, with a warning and an empty `clients`, when the router does not answer, for example because a browser holds its one session. A read never fails a plan, so checks built on it should test `available` first.

## Limitations

- The provider manages the router's main network list (`dhcp_staticlist`). ASUS SDN/guest-network reservation lists are not managed.
- The HTTP API is undocumented and may differ between models and firmware versions.
- Applying changes restarts the router's dnsmasq service, which can briefly interrupt DHCP and DNS.
- ASUS routers use a self-signed certificate, so pin it with `tls_fingerprint`. Never expose the router's administration interface to the internet.
- The router allows one signed-in session. The provider serializes its own calls, but a signed-in browser tab still locks it out.

This project is not affiliated with or endorsed by ASUS.

## Development

```bash
go test ./...
go vet ./...
```

The test suite runs against a fake router that implements the firmware's login, cookie, `appGet`, `applyapp` and logout flows. Live router behavior was verified manually against an RT-BE58U on firmware `3.0.0.6.102_40338`.

| File | Purpose |
| --- | --- |
| `main.go`, `provider.go` | Provider server entry point, schema and configuration |
| `resource.go`, `dhcp_settings.go`, `clients.go` | The Terraform layer: `asus_dhcp_reservations`, `asus_dhcp_settings` and the `asus_clients` data source |
| `internal/router/client.go` | Router sign-in, certificate pinning, the one-session lock and the list calls |
| `internal/router/settings.go`, `clients.go` | The DHCP settings and the device list |
| `internal/router/validate.go`, `decode.go` | Reservation and settings validation, removals, and the MAC and host name decoder |
| `internal/router/router_test.go` | Fake-router tests of the client |
| `internal/router/testdata/` | A sanitized `get_clientlist` answer, cut to the fields the client reads, with invented MACs, names and addresses |
| `resource_test.go` | Tests of the Terraform layer |

The Terraform layer holds only schemas and plan logic and calls the `internal/router` package, which knows nothing about Terraform. A new resource is a schema plus a few calls.

## License

[MIT](LICENSE)
