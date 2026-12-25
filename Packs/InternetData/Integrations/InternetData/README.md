Enrich IP addresses with their location, network, company and abuse contact, and whether each is a VPN, a proxy, a Tor node or hosting, from [InternetData](https://internetdata.io). Also looks up AS numbers and domains.

## Get an API key

1. Sign up at [internetdata.io](https://internetdata.io): a free key, with no credit card required.
2. Copy your key from the API keys page of the console.
3. Paste it into the instance's **API Key**.

A free key answers the location, network, Tor and privacy relays. The VPN, proxy and hosting checks, the city, company and abuse contact come with a paid plan, at the volume you need: [internetdata.io/pricing](https://internetdata.io/pricing). When the key's plan leaves out a check, the War Room says so, and an address with nothing detected is never scored as clean.

## Configure InternetData in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Server URL | The base URL of the InternetData API. | True |
| API Key | Your InternetData API key, sent in the X-Api-Key header of every request. A free key, with no card, is at [internetdata.io](https://internetdata.io). | True |
| Use system proxy settings | Send the integration's requests through the proxy the Cortex server is set to use. | False |
| Trust any certificate (not secure) | Skip checking the API's TLS certificate, for a network that inspects TLS with its own. | False |
| Source Reliability | Reliability of the source providing the intelligence data. | True |

## Scoring

A VPN, a Tor node or a proxy scores the address **Suspicious**. A privacy relay (iCloud Private Relay, Cloudflare WARP) is shared by its users, so it counts as a relay alone: the proxy flags its exits answer show as tags but don't score it. Hosting, CDN and bot only tag the address. Nothing scores it Good, since a clean answer means only that none of the checks the key's plan includes matched.

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### ip

***
Returns an IP address's location, the venue its network serves, its network, company and abuse contact, and whether it is a VPN, proxy, Tor node, privacy relay or hosting. A VPN, proxy or Tor node scores the address Suspicious.

#### Base Command

`ip`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| ip | A comma-separated list of IP addresses, IPv4 or IPv6. A private or reserved address is skipped. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| IP.Address | String | The IP address. |
| IP.ASN | String | The autonomous system number announcing the address, for example AS15169. |
| IP.ASOwner | String | The name of the autonomous system. |
| IP.Hostname | String | The name the address's reverse DNS record points to. |
| IP.Geo.Country | String | The two-letter code of the country the address is in. |
| IP.Geo.Description | String | The city, region and country the address is in. |
| IP.Geo.Location | String | The latitude and longitude of the address. |
| IP.Region | String | The region the address is in. |
| IP.Organization.Name | String | The company that uses the address. |
| IP.Organization.Type | String | The kind of company that uses the address, such as isp, business or hosting. |
| IP.Registrar.Abuse.Name | String | The name of the address's abuse contact. |
| IP.Registrar.Abuse.Email | String | The email address of the address's abuse contact. |
| IP.Registrar.Abuse.Phone | String | The phone number of the address's abuse contact. |
| IP.Registrar.Abuse.Network | String | The network the abuse contact covers. |
| IP.Tags | Unknown | What InternetData detected on the address, such as vpn, tor, residential proxy or hosting. |
| DBotScore.Indicator | String | The indicator that was tested. |
| DBotScore.Type | String | The indicator type. |
| DBotScore.Vendor | String | The vendor used to calculate the score. |
| DBotScore.Score | Number | The actual score. |
| DBotScore.Reliability | String | Reliability of the source providing the intelligence data. |
| InternetData.IP.ip | String | The IP address looked up. |
| InternetData.IP.is_vpn | Boolean | Whether the address is a VPN server. Absent when the key's plan leaves out the VPN check. |
| InternetData.IP.is_tor | Boolean | Whether the address is a Tor node. |
| InternetData.IP.is_relay | Boolean | Whether the address is a privacy relay's exit, such as iCloud Private Relay or Cloudflare WARP. |
| InternetData.IP.is_resproxy | Boolean | Whether the address was seen as a residential proxy. Absent when the key's plan leaves out the proxy checks. |
| InternetData.IP.is_dcproxy | Boolean | Whether the address was seen as a datacenter proxy. Absent when the key's plan leaves out the proxy checks. |
| InternetData.IP.is_mobproxy | Boolean | Whether the address was seen as a mobile proxy. Absent when the key's plan leaves out the proxy checks. |
| InternetData.IP.is_ispproxy | Boolean | Whether the address was seen as an ISP proxy. Absent when the key's plan leaves out the proxy checks. |
| InternetData.IP.is_pubproxy | Boolean | Whether the address is an open public proxy. Absent when the key's plan leaves out the proxy checks. |
| InternetData.IP.is_hosting | Boolean | Whether the address belongs to a hosting provider. Absent when the key's plan leaves out the hosting check. |
| InternetData.IP.is_anycast | Boolean | Whether the address is announced from many places at once. |
| InternetData.IP.is_place | Boolean | Whether the address's network serves a venue, such as an airport, a hotel or a campus. Absent when the key's plan leaves out the place. |
| InternetData.IP.vpn.provider_name | String | The VPN provider's name, empty when the range is unattributed. |
| InternetData.IP.location.country | String | The two-letter code of the country the address is in. |
| InternetData.IP.location.city | String | The city the address is in. |
| InternetData.IP.place.name | String | The venue the address's network serves, empty when it serves none. |
| InternetData.IP.place.category | String | The kind of venue, such as airport, hotel or university. |
| InternetData.IP.asn.asn | Number | The autonomous system number announcing the address. |
| InternetData.IP.asn.name | String | The name of the autonomous system. |
| InternetData.IP.asn.prefix | String | The announced prefix holding the address. |
| InternetData.IP.company.name | String | The company that uses the address. |
| InternetData.IP.abuse.email | String | The email address of the address's abuse contact. |
| InternetData.IP.hostname | String | The name the address's reverse DNS record points to, empty when it has none. |

#### Command example

```!ip ip=185.220.101.1```

#### Context Example

```json
{
    "IP(val.Address && val.Address == obj.Address)": [
        {
            "Address": "185.220.101.1",
            "ASN": "AS60729",
            "ASOwner": "Stiftung Erneuerbare Freiheit",
            "Region": "State of Berlin",
            "Registrar": {
                "Abuse": {
                    "Name": "Artikel10 e.V. Abuse Handling",
                    "Network": "185.220.101.0-185.220.101.31",
                    "Email": "abuse@artikel10.org"
                }
            },
            "Hostname": "berlin01.tor-exit.artikel10.org",
            "Geo": {
                "Location": "52.52437:13.41053",
                "Country": "DE",
                "Description": "Berlin, State of Berlin, Germany"
            },
            "Organization": {
                "Name": "Artikel10 e.V.",
                "Type": "business"
            },
            "Tags": [
                "tor",
                "residential proxy",
                "public proxy",
                "hosting"
            ]
        }
    ],
    "DBotScore(val.Indicator && val.Indicator == obj.Indicator && val.Vendor == obj.Vendor && val.Type == obj.Type)": [
        {
            "Indicator": "185.220.101.1",
            "Type": "ip",
            "Vendor": "InternetData",
            "Score": 2,
            "Reliability": "C - Fairly reliable"
        }
    ],
    "InternetData.IP(val.ip && val.ip == obj.ip)": {
        "ip": "185.220.101.1",
        "is_bogon": false,
        "is_vpn": false,
        "is_tor": true,
        "is_relay": false,
        "is_resproxy": true,
        "is_dcproxy": false,
        "is_mobproxy": false,
        "is_ispproxy": false,
        "is_pubproxy": true,
        "is_hosting": true,
        "is_cdn": false,
        "is_bot": false,
        "is_anycast": false,
        "is_carrier": false,
        "is_satellite": false,
        "is_ssh": false,
        "is_smtp": false,
        "is_web": true,
        "is_dns_resolver": false,
        "is_bittorrent": false,
        "location": {
            "continent": "EU",
            "continent_name": "Europe",
            "country": "DE",
            "country_name": "Germany",
            "timezone": "Europe/Berlin",
            "currency_code": "EUR",
            "currency_name": "Euro",
            "currency_symbol": "€",
            "flag_emoji": "🇩🇪",
            "flag_unicode": "U+1F1E9 U+1F1EA",
            "region": "State of Berlin",
            "region_code": "DE-BE",
            "city": "Berlin",
            "postal_code": "10119",
            "latitude": 52.52437,
            "longitude": 13.41053,
            "accuracy_radius": 10,
            "geoname_id": "2950159",
            "dma_code": "",
            "last_changed": "2026-10-07"
        },
        "vpn": {},
        "tor": {
            "provider": "",
            "provider_name": "",
            "confidence": "high",
            "last_seen": "2026-12-15"
        },
        "relay": {},
        "resproxy": {
            "provider": "onesproxy",
            "provider_name": "OnesProxy",
            "first_seen": "2026-10-05",
            "last_seen": "2026-12-06",
            "hits": 5,
            "hits_days_pct": 1,
            "providers_num": 5
        },
        "dcproxy": {},
        "mobproxy": {},
        "ispproxy": {},
        "pubproxy": {
            "entry": false,
            "exit": true,
            "protocols": [
                "http",
                "https",
                "socks4",
                "socks5"
            ],
            "num_ports": 0,
            "num_proxies": 25,
            "last_seen": "2026-12-14",
            "last_usable": "2026-12-14"
        },
        "hosting": {
            "provider": "",
            "provider_name": "",
            "confidence": "high",
            "last_seen": "2026-12-14"
        },
        "cdn": {},
        "bot": {},
        "asn": {
            "asn": 60729,
            "name": "Stiftung Erneuerbare Freiheit",
            "domain": "zwiebelfreunde.de",
            "type": "hosting",
            "prefix": "185.220.101.0/24",
            "country": "DE",
            "rpki_status": "valid"
        },
        "company": {
            "name": "Artikel10 e.V.",
            "domain": "artikel10.org",
            "type": "business",
            "country": "DE"
        },
        "hostname": "berlin01.tor-exit.artikel10.org",
        "abuse": {
            "email": "abuse@artikel10.org",
            "name": "Artikel10 e.V. Abuse Handling",
            "phone": "",
            "address": "Rueckertstrasse 41, 22089 Hamburg, Germany",
            "country": "DE",
            "network": "185.220.101.0-185.220.101.31",
            "validated": false,
            "unvalidated_since": ""
        },
        "cap_reached": false
    }
}
```

#### Human Readable Output

>### InternetData results for 185.220.101.1
>
>|IP|Detections|Country|City|ASN|AS owner|Company|Abuse contact|Hostname|
>|---|---|---|---|---|---|---|---|---|
>| 185.220.101.1 | Tor, Residential proxy, Public proxy, Hosting | Germany | Berlin | AS60729 | Stiftung Erneuerbare Freiheit | Artikel10 e.V. | `<abuse@artikel10.org>` | berlin01.tor-exit.artikel10.org |

#### Command example

```!ip ip=8.8.8.8```

#### Context Example

```json
{
    "IP(val.Address && val.Address == obj.Address)": [
        {
            "Address": "8.8.8.8",
            "ASN": "AS15169",
            "ASOwner": "Google LLC",
            "Region": "California",
            "Registrar": {
                "Abuse": {
                    "Name": "Abuse",
                    "Network": "8.8.8.0-8.8.8.255",
                    "Phone": "+1-650-253-0000",
                    "Email": "network-abuse@google.com"
                }
            },
            "Hostname": "dns.google",
            "Geo": {
                "Location": "37.38605:-122.08385",
                "Country": "US",
                "Description": "Mountain View, California, United States"
            },
            "Organization": {
                "Name": "Google LLC",
                "Type": "hosting"
            },
            "Tags": [
                "hosting"
            ]
        }
    ],
    "DBotScore(val.Indicator && val.Indicator == obj.Indicator && val.Vendor == obj.Vendor && val.Type == obj.Type)": [
        {
            "Indicator": "8.8.8.8",
            "Type": "ip",
            "Vendor": "InternetData",
            "Score": 0,
            "Reliability": "C - Fairly reliable"
        }
    ],
    "InternetData.IP(val.ip && val.ip == obj.ip)": {
        "ip": "8.8.8.8",
        "is_bogon": false,
        "is_vpn": false,
        "is_tor": false,
        "is_relay": false,
        "is_resproxy": false,
        "is_dcproxy": false,
        "is_mobproxy": false,
        "is_ispproxy": false,
        "is_pubproxy": false,
        "is_hosting": true,
        "is_cdn": false,
        "is_bot": false,
        "is_anycast": true,
        "is_carrier": false,
        "is_satellite": false,
        "is_ssh": false,
        "is_smtp": false,
        "is_web": true,
        "is_dns_resolver": true,
        "is_bittorrent": false,
        "location": {
            "continent": "NA",
            "continent_name": "North America",
            "country": "US",
            "country_name": "United States",
            "timezone": "America/Los_Angeles",
            "currency_code": "USD",
            "currency_name": "Dollar",
            "currency_symbol": "$",
            "flag_emoji": "🇺🇸",
            "flag_unicode": "U+1F1FA U+1F1F8",
            "region": "California",
            "region_code": "US-CA",
            "city": "Mountain View",
            "postal_code": "94040",
            "latitude": 37.38605,
            "longitude": -122.08385,
            "accuracy_radius": 20000,
            "geoname_id": "5375480",
            "dma_code": "807",
            "last_changed": "2026-10-07"
        },
        "vpn": {},
        "tor": {},
        "relay": {},
        "resproxy": {},
        "dcproxy": {},
        "mobproxy": {},
        "ispproxy": {},
        "pubproxy": {},
        "hosting": {
            "provider": "google",
            "provider_name": "Google",
            "confidence": "high",
            "last_seen": "2026-12-14"
        },
        "cdn": {},
        "bot": {},
        "asn": {
            "asn": 15169,
            "name": "Google LLC",
            "domain": "google.com",
            "type": "hosting",
            "prefix": "8.8.8.0/24",
            "country": "US",
            "rpki_status": "valid"
        },
        "company": {
            "name": "Google LLC",
            "domain": "google.com",
            "type": "hosting",
            "country": "US"
        },
        "hostname": "dns.google",
        "abuse": {
            "email": "network-abuse@google.com",
            "name": "Abuse",
            "phone": "+1-650-253-0000",
            "address": "1600 Amphitheatre Parkway, Mountain View, CA, 94043",
            "country": "US",
            "network": "8.8.8.0-8.8.8.255",
            "validated": true,
            "unvalidated_since": ""
        },
        "cap_reached": false
    }
}
```

#### Human Readable Output

>### InternetData results for 8.8.8.8
>
>|IP|Detections|Country|City|ASN|AS owner|Company|Abuse contact|Hostname|
>|---|---|---|---|---|---|---|---|---|
>| 8.8.8.8 | Hosting | United States | Mountain View | AS15169 | Google LLC | Google LLC | `<network-abuse@google.com>` | dns.google |

### internetdata-asn-lookup

***
Returns an autonomous system's name, country, registry, allocation date and domain.

#### Base Command

`internetdata-asn-lookup`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| asn | The AS number, for example AS15169 or 15169. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| InternetData.ASN.asn | Number | The AS number. |
| InternetData.ASN.name | String | The name of the autonomous system. |
| InternetData.ASN.country | String | The two-letter code of the country the AS is registered in. |
| InternetData.ASN.registry | String | The regional internet registry that allocated the AS number. |
| InternetData.ASN.allocated | Date | The date the AS number was allocated, in ISO 8601 format (e.g., 2000-03-30). |
| InternetData.ASN.domain | String | The domain of the organization that runs the AS. |

#### Command example

```!internetdata-asn-lookup asn=AS15169```

#### Context Example

```json
{
    "InternetData.ASN(val.asn && val.asn == obj.asn)": {
        "asn": 15169,
        "name": "Google LLC",
        "country": "US",
        "registry": "arin",
        "allocated": "2000-03-30",
        "domain": "google.com",
        "type": "hosting",
        "num_ips": 1690368,
        "num_prefixes4": 1282,
        "num_prefixes6": 175,
        "rpki_valid": 1453,
        "rpki_invalid": 4,
        "rpki_not_found": 0,
        "rank": 1651,
        "tier1": false,
        "num_upstreams": 11,
        "num_peers": 419,
        "num_downstreams": 18,
        "cap_reached": false
    }
}
```

#### Human Readable Output

>### InternetData results for AS15169
>
>|ASN|Name|Country|Registry|Allocated|Domain|
>|---|---|---|---|---|---|
>| AS15169 | Google LLC | US | arin | 2000-03-30 | google.com |

### internetdata-domain-lookup

***
Returns whether a domain is registered and which DNS records it has.

#### Base Command

`internetdata-domain-lookup`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| domain | The domain name, for example example.com. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| InternetData.Domain.domain | String | The domain looked up. |
| InternetData.Domain.is_registered | Boolean | Whether the domain is registered. |
| InternetData.Domain.has_a | Boolean | Whether the domain has an A record. |
| InternetData.Domain.has_aaaa | Boolean | Whether the domain has an AAAA record. |
| InternetData.Domain.has_mx | Boolean | Whether the domain has an MX record. |
| InternetData.Domain.has_ns | Boolean | Whether the domain has an NS record. |
| InternetData.Domain.has_cname | Boolean | Whether the domain has a CNAME record. |

#### Command example

```!internetdata-domain-lookup domain=github.com```

#### Context Example

```json
{
    "InternetData.Domain(val.domain && val.domain == obj.domain)": {
        "domain": "github.com",
        "is_registered": true,
        "is_disposable": false,
        "has_a": true,
        "has_aaaa": false,
        "has_mx": true,
        "has_ns": true,
        "has_cname": false,
        "hosting": [
            {
                "ip": "140.82.121.4",
                "asn": {
                    "asn": 36459,
                    "name": "GitHub, Inc.",
                    "domain": "github.com",
                    "type": "hosting",
                    "prefix": "140.82.121.0/24",
                    "country": "US",
                    "rpki_status": "valid"
                }
            }
        ],
        "cohosted_domains": {
            "ip": "140.82.121.4",
            "total": 28,
            "domains": [
                "octocaptcha.com",
                "adamatbi.com",
                "subthread.dev",
                "chriskxu.me",
                "ssleasy.top",
                "jiaji35.cfd",
                "hldock.com",
                "admiralx-vwa.top",
                "brus.wtf",
                "dasrepo.com"
            ]
        },
        "reverse_ns": {
            "total": 3,
            "domains": [
                "1145141919810.tech",
                "donyt.ma",
                "williammancenido.org"
            ]
        },
        "reverse_mx": {
            "total": 1,
            "domains": [
                "laoli.com.br"
            ]
        },
        "company": {
            "name": "GitHub, Inc.",
            "domain": "github.com",
            "type": "hosting",
            "country": "US"
        },
        "disposable": {},
        "cap_reached": false
    }
}
```

#### Human Readable Output

>### InternetData results for github.com
>
>|Domain|Registered|DNS records|
>|---|---|---|
>| github.com | true | A, MX, NS |
