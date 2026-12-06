export type JsonObject = Record<string, unknown>;

export type MetadataProfile = "openid4vci-1.0" | "openid4vci-draft-11";

export interface MetadataResult {
  issuerIdentifier: string;
  metadataUrl: string;
  metadataHttpStatus?: number;
  authorizationServer: string;
  authorizationMetadataUrl: string;
  authorizationServerHttpStatus?: number;
  credentialIssuerMetadata: JsonObject;
  authorizationServerMetadata?: JsonObject;
  authorizationServerError?: string;
  profile: MetadataProfile;
}

export interface OfferInspection {
  offer: JsonObject;
  configurationIds: string[];
  grants: string[];
  findings: string[];
  fatal: string[];
}

export interface JwtInspection {
  compact: string;
  header: JsonObject;
  payload: JsonObject;
  signature: string;
  signatureVerified: false;
}
