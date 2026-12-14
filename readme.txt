=== TLDers WHOIS & RDAP Lookup ===
Contributors: tlders
Tags: whois, rdap, domain lookup, domain name, registrar
Requires at least: 6.5
Tested up to: 7.1
Requires PHP: 8.0
Requires Plugins: tlders-core
Stable tag: 0.2.2
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Domain registration lookup for your visitors: registrar, dates, status, name servers and DNSSEC, from RDAP with a WHOIS fallback.

== Description ==

* **RDAP first:** uses the IANA bootstrap file to ask the right registry, and walks up from subdomains to the registered name.
* **WHOIS fallback:** port-43 WHOIS for TLDs without RDAP (optional).
* **Clear results:** registrar, IANA ID, registration, update and expiry dates (with days left), status, name servers, DNSSEC and abuse contact.
* **Caching and rate limits** keep registries and your server happy.
* **Shortcode** `[tlders_whois]` and a block in TLDers Blocks.

= TLDers Pro =

Everything above is free and complete. The optional TLDers Pro add-on adds:
* bulk lookups of up to 100 domains with CSV export
* domain watch: an email when status, registrar, name servers or expiry change, with change history
* a Register button with your affiliate link for unregistered domains

= Your data =

Deleting the plugin keeps its settings unless you tick **Delete a TLDers plugin's data when the plugin is deleted** on the TLDers dashboard first.

= External services =

The domain names visitors look up are sent to the IANA RDAP bootstrap service (https://data.iana.org/rdap/dns.json, IANA privacy policy: https://www.icann.org/privacy/policy) to find the registry, and then to that registry's RDAP server, or to its WHOIS server on port 43 when the fallback is on. Nothing else about the visitor is sent. Results are cached on your server for the hours you set.

== Changelog ==

= 0.2.2 =
* Filter and escape output (WordPress.org plugin review).
* Requires TLDers Core 0.4.0.

= 0.2.1 =
* Tested with WordPress 7.1. Code fixes found by Plugin Check.

= 0.2.0 =
* Free vs Pro: Pro feature declarations and hooks for TLDers Pro.
* Requires TLDers Core 0.3.0.

= 0.1.0 =
* First release.
