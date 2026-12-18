import { createFeedConnector, type FeedConfig } from "./feeds.js";

/**
 * Feeds RSS/Atom oficiales. Cada uno verifica robots.txt, usa GET condicional y su propio límite.
 * Agregar un feed = sumar una entrada acá (y un fixture real con su test).
 */
export const FEEDS: FeedConfig[] = [
  // --- Fabricantes (nivel A) ---
  {
    meta: { id: "paloalto-psirt", name: "Palo Alto Networks PSIRT", homepage: "https://security.paloaltonetworks.com", tier: "A", publisher: "paloaltonetworks", every: "1h" },
    url: "https://security.paloaltonetworks.com/rss.xml", kind: "advisory", vendor: "Palo Alto Networks",
    idPattern: { scheme: "PAN-SA", re: /PAN-SA-\d{4}-\d{4}/ },
  },
  {
    meta: { id: "fortinet-psirt", name: "Fortinet PSIRT", homepage: "https://fortiguard.fortinet.com/psirt", tier: "A", publisher: "fortinet", every: "1h" },
    url: "https://filestore.fortinet.com/fortiguard/rss/ir.xml", kind: "advisory", vendor: "Fortinet",
    idPattern: { scheme: "FG-IR", re: /FG-IR-\d{2}-\d{3,}/ },
  },
  {
    meta: { id: "chrome-releases", name: "Chrome Releases", homepage: "https://chromereleases.googleblog.com", tier: "A", publisher: "google", every: "1h" },
    url: "https://feeds.feedburner.com/GoogleChromeReleases", kind: "advisory", vendor: "Google", cvesFromContent: true,
  },
  {
    meta: { id: "oracle-security", name: "Oracle Security Alerts", homepage: "https://www.oracle.com/security-alerts/", tier: "A", publisher: "oracle", every: "2h" },
    url: "https://www.oracle.com/ocom/groups/public/@otn/documents/webcontent/rss-otn-sec.xml", kind: "advisory", vendor: "Oracle",
  },
  {
    meta: { id: "ubuntu-usn", name: "Ubuntu Security Notices", homepage: "https://ubuntu.com/security/notices", tier: "A", publisher: "canonical", every: "1h" },
    url: "https://ubuntu.com/security/notices/rss.xml", kind: "advisory", vendor: "Canonical",
    idPattern: { scheme: "USN", re: /USN-\d+-\d+/ }, cvesFromContent: true,
  },
  {
    meta: { id: "debian-dsa", name: "Debian Security Advisories", homepage: "https://www.debian.org/security/", tier: "A", publisher: "debian", every: "1h" },
    url: "https://www.debian.org/security/dsa", kind: "advisory", vendor: "Debian",
    idPattern: { scheme: "DSA", re: /DSA-\d+-\d+/ },
  },
  // --- CERTs (nivel A) ---
  {
    meta: { id: "cert-cc", name: "CERT/CC Vulnerability Notes", homepage: "https://kb.cert.org/vuls/", tier: "A", publisher: "certcc", every: "1h" },
    url: "https://www.kb.cert.org/vuls/atomfeed/", kind: "advisory", cvesFromContent: true,
    idPattern: { scheme: "VU", re: /VU#\d+/ },
  },
  {
    meta: { id: "cert-eu", name: "CERT-EU", homepage: "https://cert.europa.eu/publications/security-advisories/", tier: "A", publisher: "cert-eu", every: "1h" },
    url: "https://cert.europa.eu/publications/security-advisories-rss", kind: "advisory",
    idPattern: { scheme: "CERT-EU", re: /\b20\d{2}-\d{3}\b/ },
  },
  {
    meta: { id: "ncsc-uk", name: "NCSC UK", homepage: "https://www.ncsc.gov.uk", tier: "A", publisher: "ncsc-uk", every: "1h" },
    url: "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml", kind: "advisory",
  },
  {
    meta: { id: "incibe-cert", name: "INCIBE-CERT", homepage: "https://www.incibe.es/incibe-cert/alerta-temprana/avisos", tier: "A", publisher: "incibe", every: "1h" },
    url: "https://www.incibe.es/incibe-cert/alerta-temprana/avisos/feed", kind: "advisory", cvesFromContent: true, lang: "es",
  },
  // --- Investigación (nivel B) ---
  {
    meta: { id: "talos", name: "Cisco Talos", homepage: "https://blog.talosintelligence.com", tier: "B", publisher: "cisco-talos", every: "1h" },
    url: "https://blog.talosintelligence.com/rss/", kind: "research",
  },
  {
    meta: { id: "unit42", name: "Unit 42", homepage: "https://unit42.paloaltonetworks.com", tier: "B", publisher: "unit42", every: "1h" },
    url: "https://unit42.paloaltonetworks.com/feed/", kind: "research",
  },
  {
    meta: { id: "securelist", name: "Kaspersky Securelist", homepage: "https://securelist.com", tier: "B", publisher: "kaspersky", every: "1h" },
    url: "https://securelist.com/feed/", kind: "research",
  },
  {
    meta: { id: "eset-research", name: "ESET WeLiveSecurity", homepage: "https://www.welivesecurity.com", tier: "B", publisher: "eset", every: "1h" },
    url: "https://www.welivesecurity.com/en/rss/feed/", kind: "research",
  },
  {
    meta: { id: "checkpoint-research", name: "Check Point Research", homepage: "https://research.checkpoint.com", tier: "B", publisher: "checkpoint", every: "1h" },
    url: "https://research.checkpoint.com/feed/", kind: "research",
  },
  {
    meta: { id: "sans-isc", name: "SANS Internet Storm Center", homepage: "https://isc.sans.edu", tier: "B", publisher: "sans", every: "1h", rateLimit: { max: 1, perMs: 60_000 } },
    url: "https://isc.sans.edu/rssfeed_full.xml", kind: "research",
  },
  // --- Medios (nivel C): solo título, fecha, enlace y resumen propio ---
  {
    meta: { id: "bleepingcomputer", name: "BleepingComputer", homepage: "https://www.bleepingcomputer.com", tier: "C", publisher: "bleepingcomputer", every: "30m" },
    url: "https://www.bleepingcomputer.com/feed/", kind: "news",
  },
  {
    meta: { id: "thehackernews", name: "The Hacker News", homepage: "https://thehackernews.com", tier: "C", publisher: "thehackernews", every: "30m" },
    url: "https://feeds.feedburner.com/TheHackersNews", kind: "news",
  },
  {
    meta: { id: "securityweek", name: "SecurityWeek", homepage: "https://www.securityweek.com", tier: "C", publisher: "securityweek", every: "30m" },
    url: "https://www.securityweek.com/feed/", kind: "news",
  },
  {
    meta: { id: "therecord", name: "The Record", homepage: "https://therecord.media", tier: "C", publisher: "therecord", every: "30m" },
    url: "https://therecord.media/feed", kind: "news",
  },
  {
    meta: { id: "darkreading", name: "Dark Reading", homepage: "https://www.darkreading.com", tier: "C", publisher: "darkreading", every: "30m" },
    url: "https://www.darkreading.com/rss.xml", kind: "news",
  },
  {
    meta: { id: "krebsonsecurity", name: "Krebs on Security", homepage: "https://krebsonsecurity.com", tier: "C", publisher: "krebs", every: "1h" },
    url: "https://krebsonsecurity.com/feed/", kind: "news",
  },
];

export const feedConnectors = FEEDS.map(createFeedConnector);
