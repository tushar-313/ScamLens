import { createHash } from "node:crypto";

export interface MediaSignal {
  file_name: string | null;
  declared_mime: string | null;
  detected_mime: string | null;
  byte_size: number;
  sha256: string | null;
  sha3_256: string | null;
  mime_mismatch: boolean;
  width: number | null;
  height: number | null;
  camera_make: string | null;
  camera_model: string | null;
  software: string | null;
  datetime_original: string | null;
  datetime_modified: string | null;
  has_exif: boolean;
  ai_markers: string[];
  editor_markers: string[];
  metadata_flags: string[];
}

export const MAX_MEDIA_BYTES = 5 * 1024 * 1024;

const AI_KEYWORDS = [
  "midjourney",
  "stable diffusion",
  "dall-e",
  "dalle",
  "firefly",
  "synthid",
  "imagen",
  "flux",
  "comfyui",
  "automatic1111",
  "leonardo",
  "runway",
  "kling",
];
const EDITOR_KEYWORDS = [
  "photoshop",
  "gimp",
  "affinity",
  "lightroom",
  "canva",
  "picsart",
  "snapseed",
  "facetune",
  "paint.net",
  "remove.bg",
  "pixlr",
  "figma",
];

function stripDataUrl(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith("data:") && trimmed.includes(",")) {
    return trimmed.slice(trimmed.indexOf(",") + 1).trim();
  }
  return trimmed;
}

function detectMimeByMagic(buffer: Buffer): string | null {
  if (buffer.length < 4) return null;
  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return "image/jpeg";
  }
  if (
    buffer.length >= 8 &&
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47
  ) {
    return "image/png";
  }
  if (buffer.subarray(0, 4).toString("ascii") === "GIF8") {
    return "image/gif";
  }
  if (
    buffer.length >= 12 &&
    buffer.subarray(0, 4).toString("ascii") === "RIFF" &&
    buffer.subarray(8, 12).toString("ascii") === "WEBP"
  ) {
    return "image/webp";
  }
  if (buffer.subarray(0, 4).toString("ascii") === "%PDF") {
    return "application/pdf";
  }
  if (buffer[0] === 0x50 && buffer[1] === 0x4b && buffer[2] === 0x03) {
    return "application/zip";
  }
  return null;
}

function readPngDimensions(
  buffer: Buffer,
): { width: number; height: number } | null {
  if (buffer.length < 24) return null;
  if (buffer.subarray(12, 16).toString("ascii") !== "IHDR") return null;
  const width = buffer.readUInt32BE(16);
  const height = buffer.readUInt32BE(20);
  if (width === 0 || height === 0) return null;
  return { width, height };
}

function readJpegDimensions(
  buffer: Buffer,
): { width: number; height: number } | null {
  let offset = 2;
  while (offset + 8 < buffer.length) {
    if (buffer[offset] !== 0xff) {
      offset += 1;
      continue;
    }
    const marker = buffer[offset + 1];
    if (
      marker === 0xc0 ||
      marker === 0xc1 ||
      marker === 0xc2 ||
      marker === 0xc3
    ) {
      const height = buffer.readUInt16BE(offset + 5);
      const width = buffer.readUInt16BE(offset + 7);
      if (width > 0 && height > 0) return { width, height };
      return null;
    }
    if (marker === 0xd8 || marker === 0xd9) {
      offset += 2;
      continue;
    }
    if (offset + 4 >= buffer.length) break;
    const length = buffer.readUInt16BE(offset + 2);
    if (length < 2) break;
    offset += 2 + length;
  }
  return null;
}

export function extractMediaSignal(input: {
  base64_data: string;
  mime_type?: string | null;
  file_name?: string | null;
}): { signal: MediaSignal; buffer: Buffer } | null {
  const cleaned = stripDataUrl(input.base64_data);
  if (
    !cleaned ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(
      cleaned,
    )
  )
    return null;
  const buffer = Buffer.from(cleaned, "base64");
  if (buffer.length === 0 || buffer.length > MAX_MEDIA_BYTES) return null;

  const declared = input.mime_type?.toLowerCase().trim() || null;
  const detected = detectMimeByMagic(buffer);
  if (
    !detected ||
    !["image/jpeg", "image/png", "image/gif", "image/webp"].includes(detected)
  )
    return null;
  const mimeMismatch = Boolean(declared && detected && declared !== detected);

  const sha256 = createHash("sha256").update(buffer).digest("hex");
  const sha3_256 = createHash("sha3-256").update(buffer).digest("hex");

  const dims =
    detected === "image/png"
      ? readPngDimensions(buffer)
      : detected === "image/jpeg"
        ? readJpegDimensions(buffer)
        : null;

  // Scan the metadata head (first 128 KB) as latin1 for EXIF/XMP/PNG markers
  const headText = buffer.subarray(0, 128 * 1024).toString("latin1");
  const lowerHead = headText.toLowerCase();
  const hasExif =
    lowerHead.includes("exif\0\0") ||
    lowerHead.includes("http://ns.adobe.com/exif");

  const aiMarkers = AI_KEYWORDS.filter((kw) => lowerHead.includes(kw));
  const editorMarkers = EDITOR_KEYWORDS.filter((kw) => lowerHead.includes(kw));

  const timestamps = Array.from(
    headText.matchAll(/\b(20\d{2}:\d{2}:\d{2}\s\d{2}:\d{2}:\d{2})\b/g),
  ).map((match) => match[1]!);
  const uniqueTimes = Array.from(new Set(timestamps));

  const metadataFlags: string[] = [];
  if (mimeMismatch) metadataFlags.push("mime_mismatch");
  if (!hasExif) metadataFlags.push("missing_exif");
  if (aiMarkers.length > 0) metadataFlags.push("ai_metadata_marker");
  if (editorMarkers.length > 0) metadataFlags.push("editor_metadata_marker");
  if (uniqueTimes.length >= 2) metadataFlags.push("multiple_exif_timestamps");

  const softwareMatch = headText.match(
    /(?:Software|CreatorTool)[":=\s>]{1,6}([A-Za-z0-9._\s/-]{3,60})/,
  );

  return {
    buffer,
    signal: {
      file_name: input.file_name?.slice(0, 160) ?? null,
      declared_mime: declared,
      detected_mime: detected,
      byte_size: buffer.length,
      sha256,
      sha3_256,
      mime_mismatch: mimeMismatch,
      width: dims?.width ?? null,
      height: dims?.height ?? null,
      camera_make: null,
      camera_model: null,
      software: softwareMatch?.[1]?.trim() ?? null,
      datetime_original: null,
      datetime_modified: null,
      has_exif: hasExif,
      ai_markers: aiMarkers,
      editor_markers: editorMarkers,
      metadata_flags: metadataFlags,
    },
  };
}
