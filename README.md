# TLDers WHOIS & RDAP Lookup

Domain registration lookup via RDAP (IANA bootstrap) with WHOIS port-43 fallback. Shortcode: [tlders_whois]

**Requires:** [TLDers Core](https://github.com/tlderscom/tlders-core-wordpress) **0.3.0 or newer**, which must be installed and active first.

**Requirements:** WordPress 6.5+, PHP 8.0+.

## Free and Pro
Everything above is free and complete. [TLDers Pro](https://tlders.com/) adds:
- **Bulk lookup:** up to 100 domains, with CSV export.
- **Domain watch:** email alerts on changes, with a change history.
- **Register button:** your affiliate link for unregistered domains.

**Hooks** (version 0.2.0):
- `Module::lookup_domain( $domain, $ttl )` runs a lookup with the plugin's settings.
- A `register_url` in the `tlders_whois_result` filter adds a Register button.

## Your data
Deleting the plugin keeps its settings unless **Delete a TLDers plugin's data when the plugin is deleted** is ticked on the TLDers dashboard. See `uninstall.php`.

## Install
Copy this folder to `wp-content/plugins/tlders-whois-rdap/` (the folder must be named `tlders-whois-rdap`), or zip it and upload it in **Plugins → Add New → Upload**. Then activate it.

Settings: **wp-admin → TLDers**.
