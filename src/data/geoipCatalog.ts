export interface GeoCountryInfo {
  code: string;
  name: string;
  region: 'DACH' | 'EU' | 'Europa' | 'Amerika' | 'Asien & Pazifik' | 'Sonstige';
}

export const GEO_COUNTRIES: GeoCountryInfo[] = [
  { code: 'DE', name: 'Deutschland', region: 'DACH' },
  { code: 'AT', name: 'Österreich', region: 'DACH' },
  { code: 'CH', name: 'Schweiz', region: 'DACH' },
  { code: 'NL', name: 'Niederlande', region: 'EU' },
  { code: 'FR', name: 'Frankreich', region: 'EU' },
  { code: 'BE', name: 'Belgien', region: 'EU' },
  { code: 'LU', name: 'Luxemburg', region: 'EU' },
  { code: 'IT', name: 'Italien', region: 'EU' },
  { code: 'ES', name: 'Spanien', region: 'EU' },
  { code: 'PL', name: 'Polen', region: 'EU' },
  { code: 'CZ', name: 'Tschechien', region: 'EU' },
  { code: 'DK', name: 'Dänemark', region: 'EU' },
  { code: 'SE', name: 'Schweden', region: 'EU' },
  { code: 'FI', name: 'Finnland', region: 'EU' },
  { code: 'IE', name: 'Irland', region: 'EU' },
  { code: 'PT', name: 'Portugal', region: 'EU' },
  { code: 'GB', name: 'Vereinigtes Königreich', region: 'Europa' },
  { code: 'NO', name: 'Norwegen', region: 'Europa' },
  { code: 'UA', name: 'Ukraine', region: 'Europa' },
  { code: 'RU', name: 'Russland', region: 'Europa' },
  { code: 'BY', name: 'Belarus', region: 'Europa' },
  { code: 'TR', name: 'Türkei', region: 'Europa' },
  { code: 'US', name: 'Vereinigte Staaten', region: 'Amerika' },
  { code: 'CA', name: 'Kanada', region: 'Amerika' },
  { code: 'BR', name: 'Brasilien', region: 'Amerika' },
  { code: 'MX', name: 'Mexiko', region: 'Amerika' },
  { code: 'CN', name: 'China', region: 'Asien & Pazifik' },
  { code: 'JP', name: 'Japan', region: 'Asien & Pazifik' },
  { code: 'KR', name: 'Südkorea', region: 'Asien & Pazifik' },
  { code: 'KP', name: 'Nordkorea', region: 'Asien & Pazifik' },
  { code: 'SG', name: 'Singapur', region: 'Asien & Pazifik' },
  { code: 'IN', name: 'Indien', region: 'Asien & Pazifik' },
  { code: 'VN', name: 'Vietnam', region: 'Asien & Pazifik' },
  { code: 'AU', name: 'Australien', region: 'Asien & Pazifik' },
  { code: 'IR', name: 'Iran', region: 'Sonstige' },
  { code: 'ZA', name: 'Südafrika', region: 'Sonstige' },
];

export const GEO_REGION_PRESETS: Record<string, { label: string; codes: string[] }> = {
  dach: {
    label: 'DACH (DE, AT, CH)',
    codes: ['DE', 'AT', 'CH'],
  },
  eu_core: {
    label: 'EU / Westeuropa',
    codes: ['DE', 'AT', 'CH', 'NL', 'FR', 'BE', 'LU', 'IT', 'ES', 'PL', 'CZ', 'DK', 'SE', 'FI', 'IE', 'PT'],
  },
  high_bot: {
    label: 'Typische Blocklist (CN, RU, KP, IR)',
    codes: ['CN', 'RU', 'KP', 'IR'],
  },
};

export interface GeoLookupResult {
  isPrivate: boolean;
  countryCode: string | null;
  countryName: string | null;
  asn: number | null;
  asnOrg: string | null;
}

const COUNTRY_NAME_MAP = new Map(GEO_COUNTRIES.map((c) => [c.code, c.name]));

export function getCountryName(code: string): string {
  return COUNTRY_NAME_MAP.get(code.toUpperCase()) ?? code.toUpperCase();
}

export function isPrivateOrLocalIp(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase();
  if (
    ip === '::1' ||
    ip === 'localhost' ||
    ip.startsWith('fc') ||
    ip.startsWith('fd') ||
    ip.startsWith('fe80:')
  ) {
    return true;
  }
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b] = parts;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 169 && b === 254) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

interface SampleGeoRange {
  prefix: string;
  countryCode: string;
  asn: number;
  asnOrg: string;
}

// Repräsentative IP-Bereiche für die Live-Simulation im Routing-Tester & GeoIP-Lookup
const SAMPLE_GEO_PREFIXES: SampleGeoRange[] = [
  { prefix: '85.214.', countryCode: 'DE', asn: 6724, asnOrg: 'STRATO AG (Deutschland)' },
  { prefix: '49.12.', countryCode: 'DE', asn: 24940, asnOrg: 'Hetzner Online GmbH (Deutschland)' },
  { prefix: '79.192.', countryCode: 'DE', asn: 3320, asnOrg: 'Deutsche Telekom AG' },
  { prefix: '203.0.113.', countryCode: 'DE', asn: 24940, asnOrg: 'Testnetz (DE simuliert)' },
  { prefix: '198.51.100.', countryCode: 'NL', asn: 9009, asnOrg: 'Testnetz (NL simuliert)' },
  { prefix: '194.208.', countryCode: 'AT', asn: 8447, asnOrg: 'A1 Telekom Austria' },
  { prefix: '178.197.', countryCode: 'CH', asn: 3303, asnOrg: 'Swisscom (Schweiz)' },
  { prefix: '8.8.', countryCode: 'US', asn: 15169, asnOrg: 'Google LLC (USA)' },
  { prefix: '1.1.', countryCode: 'US', asn: 13335, asnOrg: 'Cloudflare, Inc. (USA)' },
  { prefix: '104.248.', countryCode: 'US', asn: 14061, asnOrg: 'DigitalOcean, LLC (USA)' },
  { prefix: '185.220.', countryCode: 'NL', asn: 9009, asnOrg: 'M247 / Exit-Range (NL)' },
  { prefix: '114.114.', countryCode: 'CN', asn: 4134, asnOrg: 'Chinanet (China)' },
  { prefix: '223.5.', countryCode: 'CN', asn: 37963, asnOrg: 'Alibaba Cloud (China)' },
  { prefix: '77.88.', countryCode: 'RU', asn: 13238, asnOrg: 'Yandex LLC (Russland)' },
  { prefix: '5.188.', countryCode: 'RU', asn: 49505, asnOrg: 'Selectel / Hosting (Russland)' },
  { prefix: '51.15.', countryCode: 'FR', asn: 12876, asnOrg: 'Scaleway S.A.S. (Frankreich)' },
  { prefix: '81.2.', countryCode: 'GB', asn: 2856, asnOrg: 'BT Group (Vereinigtes Königreich)' },
  { prefix: '177.71.', countryCode: 'BR', asn: 16509, asnOrg: 'Amazon South America (Brasilien)' },
  { prefix: '133.242.', countryCode: 'JP', asn: 9370, asnOrg: 'Sakura Internet (Japan)' },
];

export const GEO_TEST_SAMPLES = [
  { label: 'DE (Hetzner)', ip: '49.12.44.10' },
  { label: 'CH (Swisscom)', ip: '178.197.22.5' },
  { label: 'US (DigitalOcean)', ip: '104.248.12.34' },
  { label: 'CN (Chinanet)', ip: '114.114.114.114' },
  { label: 'RU (Yandex)', ip: '77.88.55.242' },
  { label: 'Privat (VPN)', ip: '10.8.0.42' },
];

export function simulateGeoLookup(rawIp: string): GeoLookupResult {
  const ip = rawIp.trim();
  if (isPrivateOrLocalIp(ip)) {
    return {
      isPrivate: true,
      countryCode: null,
      countryName: null,
      asn: null,
      asnOrg: 'Privates / Lokales Netz',
    };
  }

  const matched = SAMPLE_GEO_PREFIXES.find((entry) => ip.startsWith(entry.prefix));
  if (matched) {
    return {
      isPrivate: false,
      countryCode: matched.countryCode,
      countryName: getCountryName(matched.countryCode),
      asn: matched.asn,
      asnOrg: matched.asnOrg,
    };
  }

  // Unbekannte öffentliche IP -> keine Zuordnung in Demo-Tabelle
  return {
    isPrivate: false,
    countryCode: null,
    countryName: null,
    asn: null,
    asnOrg: null,
  };
}
