# Sentinel dashboard

Open `index.html` directly in a modern browser. The page fetches public cybersecurity data in your browser; it does not need a local server, Python, packages, or API keys for the connected feeds.

The feeds refresh every five minutes. Use the **Refresh** button to check them sooner. The dashboard currently reads:

- **CISA KEV** — known exploited software vulnerabilities, through CISA's official GitHub mirror. These are exploited vulnerabilities, not reports of every individual attack.
- **NIST NVD** — recent CVE vulnerability disclosures. A CVE record does not prove that an attack occurred.
- **CISA advisories** — public alerts and defensive guidance. Browser access to this feed depends on the provider's cross-origin access policy; its status is shown separately.

The historical timeline is a small, sourced selection of past incidents. The dashboard does not monitor your device or network and cannot collect private incident reports. Some vendors, including URLhaus, require an API key for direct data access.

## Attack map

The **Attack map** card is a rotating globe drawn on a canvas. It needs no library, API key or internet connection. Drag it to turn it, or pick an incident in the list to rotate to it. Use the buttons to pause the rotation or reset the view.

- Markers show where the affected organizations or software vendors of the incidents in the timeline are based. They do not show where attackers are, and they are not live attacks.
- Incidents that spread worldwide (WannaCry, NotPetya, MOVEit) show example locations only, not a complete list.
- The land shape comes from a 1-degree land/sea bitmap made from Natural Earth 110m data (public domain), embedded in `index.html`.
- Marker coordinates are in the `SITES` object in the last `<script>` block of `index.html`. Add an entry there when you add an incident to the `attacks` list.
