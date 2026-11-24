// Leichtgewichtiger Browser-Helper für WebAuthn / FIDO2 (USB-Sicherheitsschlüssel & Passkeys)
// Ohne externe Abhängigkeiten — nutzt direkt die native Web Authentication API des Browsers.

export interface WebAuthnRegistrationOptionsJSON {
  challenge: string;
  rp: { name: string; id: string };
  user: { id: string; name: string; displayName: string };
  pubKeyCredParams: Array<{ type: 'public-key'; alg: number }>;
  timeout: number;
  attestation: AttestationConveyancePreference;
  authenticatorSelection: AuthenticatorSelectionCriteria;
  excludeCredentials?: Array<{ id: string; type: 'public-key'; transports?: string[] }>;
}

export interface WebAuthnRegistrationResult {
  id: string;
  rawId: string;
  clientDataJSON: string;
  attestationObject: string;
  authenticatorData?: string;
  publicKeySpki?: string;
  publicKeyAlgorithm?: number;
  transports: string[];
}

export interface WebAuthnAuthenticationOptionsJSON {
  challenge: string;
  rpId: string;
  timeout: number;
  userVerification: UserVerificationRequirement;
  allowCredentials: Array<{ id: string; type: 'public-key'; transports?: string[] }>;
}

export interface WebAuthnAssertionResult {
  id: string;
  rawId: string;
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
  userHandle?: string | null;
}

export function isWebAuthnSupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator !== 'undefined' &&
    typeof navigator.credentials !== 'undefined' &&
    typeof navigator.credentials.create === 'function' &&
    typeof navigator.credentials.get === 'function'
  );
}

export function base64UrlToUint8Array(base64Url: string): Uint8Array<ArrayBuffer> {
  const pad = base64Url.length % 4 === 0 ? '' : '='.repeat(4 - (base64Url.length % 4));
  const base64 = base64Url.replace(/-/g, '+').replace(/_/g, '/') + pad;
  const binary = atob(base64);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function bufferToBase64Url(buffer: ArrayBuffer | Uint8Array): string {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

export function mapWebAuthnError(err: unknown): string {
  if (err instanceof DOMException) {
    if (err.name === 'NotAllowedError') {
      const inIframe = typeof window !== 'undefined' && window.self !== window.top;
      if (inIframe) {
        return 'USB-Sicherheitsschlüssel (WebAuthn) wurde abgebrochen oder vom Browser im eingebetteten Vorschau-Iframe blockiert. Öffnen Sie FerroProxy für Hardware-Keys in einem eigenen HTTPS- oder Localhost-Tab, oder nutzen Sie die Authenticator-App (TOTP).';
      }
      return 'Vorgang abgebrochen oder Zeitüberschreitung. Bitte den USB-Sicherheitsschlüssel einstecken und bei Aufforderung berühren.';
    }
    if (err.name === 'SecurityError') {
      return 'WebAuthn erfordert eine sichere Herkunft (HTTPS oder localhost) ohne fremden Iframe-Kontext.';
    }
    if (err.name === 'InvalidStateError') {
      return 'Dieser Sicherheitsschlüssel ist bereits für Ihr Admin-Konto registriert.';
    }
    if (err.name === 'NotSupportedError') {
      return 'Der Sicherheitsschlüssel unterstützt keinen kompatiblen Algorithmus (ES256/RS256).';
    }
    return `WebAuthn-Fehler (${err.name}): ${err.message}`;
  }
  if (err instanceof Error) {
    return err.message;
  }
  return 'USB-Sicherheitsschlüssel konnte nicht angesprochen werden.';
}

export async function registerSecurityKey(
  options: WebAuthnRegistrationOptionsJSON
): Promise<WebAuthnRegistrationResult> {
  if (!isWebAuthnSupported()) {
    throw new Error('Dieser Browser unterstützt keine WebAuthn / FIDO2 Sicherheitsschlüssel.');
  }

  const publicKey: PublicKeyCredentialCreationOptions = {
    challenge: base64UrlToUint8Array(options.challenge),
    rp: options.rp,
    user: {
      id: base64UrlToUint8Array(options.user.id),
      name: options.user.name,
      displayName: options.user.displayName,
    },
    pubKeyCredParams: options.pubKeyCredParams,
    timeout: options.timeout,
    attestation: options.attestation,
    authenticatorSelection: options.authenticatorSelection,
    excludeCredentials: (options.excludeCredentials || []).map((c) => ({
      id: base64UrlToUint8Array(c.id),
      type: 'public-key' as const,
      transports: c.transports as AuthenticatorTransport[] | undefined,
    })),
  };

  const credential = (await navigator.credentials.create({
    publicKey,
  })) as PublicKeyCredential | null;

  if (!credential) {
    throw new Error('Kein Sicherheitsschlüssel zurückgegeben.');
  }

  const response = credential.response as AuthenticatorAttestationResponse;
  const transports =
    typeof response.getTransports === 'function' ? response.getTransports() : ['usb'];
  const spkiBuf = typeof response.getPublicKey === 'function' ? response.getPublicKey() : null;
  const authDataBuf =
    typeof response.getAuthenticatorData === 'function' ? response.getAuthenticatorData() : null;
  const alg =
    typeof response.getPublicKeyAlgorithm === 'function'
      ? response.getPublicKeyAlgorithm()
      : undefined;

  return {
    id: credential.id,
    rawId: bufferToBase64Url(credential.rawId),
    clientDataJSON: bufferToBase64Url(response.clientDataJSON),
    attestationObject: bufferToBase64Url(response.attestationObject),
    authenticatorData: authDataBuf ? bufferToBase64Url(authDataBuf) : undefined,
    publicKeySpki: spkiBuf ? bufferToBase64Url(spkiBuf) : undefined,
    publicKeyAlgorithm: alg,
    transports,
  };
}

export async function authenticateSecurityKey(
  options: WebAuthnAuthenticationOptionsJSON
): Promise<WebAuthnAssertionResult> {
  if (!isWebAuthnSupported()) {
    throw new Error('Dieser Browser unterstützt keine WebAuthn / FIDO2 Sicherheitsschlüssel.');
  }

  const publicKey: PublicKeyCredentialRequestOptions = {
    challenge: base64UrlToUint8Array(options.challenge),
    rpId: options.rpId,
    timeout: options.timeout,
    userVerification: options.userVerification,
    allowCredentials: options.allowCredentials.map((c) => ({
      id: base64UrlToUint8Array(c.id),
      type: 'public-key' as const,
      transports: c.transports as AuthenticatorTransport[] | undefined,
    })),
  };

  const credential = (await navigator.credentials.get({
    publicKey,
  })) as PublicKeyCredential | null;

  if (!credential) {
    throw new Error('Keine Bestätigung vom Sicherheitsschlüssel erhalten.');
  }

  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    id: credential.id,
    rawId: bufferToBase64Url(credential.rawId),
    clientDataJSON: bufferToBase64Url(response.clientDataJSON),
    authenticatorData: bufferToBase64Url(response.authenticatorData),
    signature: bufferToBase64Url(response.signature),
    userHandle: response.userHandle ? bufferToBase64Url(response.userHandle) : null,
  };
}
