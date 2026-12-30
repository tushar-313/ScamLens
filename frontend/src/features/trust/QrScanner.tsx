import jsQR from "jsqr";
import { useEffect, useRef, useState, type ChangeEvent } from "react";
import { QrCodeIcon, UploadIcon } from "../../components/Icons";

interface Props {
  onDecoded: (payload: string) => void;
}

export default function QrScanner({ onDecoded }: Props) {
  const [cameraOn, setCameraOn] = useState(false);
  const [status, setStatus] = useState("");
  const [decoded, setDecoded] = useState("");
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const rafRef = useRef<number | null>(null);

  function stopCamera() {
    if (rafRef.current !== null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((track) => track.stop());
      streamRef.current = null;
    }
    setCameraOn(false);
  }

  useEffect(() => {
    return () => stopCamera();
  }, []);

  function handleDecoded(data: string) {
    setDecoded(data);
    setStatus("Decoded locally. Running inspection…");
    stopCamera();
    onDecoded(data);
  }

  function decodeFromImage(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
    if (
      file.size > 5 * 1024 * 1024 ||
      !["image/png", "image/jpeg", "image/webp"].includes(file.type)
    ) {
      setStatus("Choose a PNG, JPEG, or WebP image under 5 MB.");
      return;
    }
    setStatus("Reading QR code from image…");
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        if (img.width * img.height > 16_000_000) {
          setStatus("QR image exceeds the 16 megapixel limit.");
          return;
        }
        const canvas = document.createElement("canvas");
        canvas.width = img.width;
        canvas.height = img.height;
        const ctx = canvas.getContext("2d");
        if (!ctx) {
          setStatus("Canvas is unavailable in this browser.");
          return;
        }
        ctx.drawImage(img, 0, 0);
        const imageData = ctx.getImageData(0, 0, img.width, img.height);
        const result = jsQR(imageData.data, imageData.width, imageData.height);
        if (result?.data) {
          handleDecoded(result.data);
        } else {
          setStatus("No readable QR code found. Try a clearer crop.");
        }
      };
      img.onerror = () => setStatus("Could not load that image file.");
      if (typeof reader.result === "string") img.src = reader.result;
    };
    reader.onerror = () => setStatus("Could not read the QR image.");
    reader.readAsDataURL(file);
    event.target.value = "";
  }

  async function startCamera() {
    setStatus("");
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: "environment" },
      });
      streamRef.current = stream;
      setCameraOn(true);
      requestAnimationFrame(() => {
        const video = videoRef.current;
        if (!video) return;
        video.srcObject = stream;
        void video.play();
        const canvas = document.createElement("canvas");
        const scanFrame = () => {
          if (!streamRef.current || !videoRef.current) return;
          if (video.readyState === video.HAVE_ENOUGH_DATA) {
            canvas.width = video.videoWidth;
            canvas.height = video.videoHeight;
            const ctx = canvas.getContext("2d");
            if (ctx) {
              ctx.drawImage(video, 0, 0);
              const frame = ctx.getImageData(0, 0, canvas.width, canvas.height);
              const found = jsQR(frame.data, frame.width, frame.height);
              if (found?.data) {
                handleDecoded(found.data);
                return;
              }
            }
          }
          rafRef.current = requestAnimationFrame(scanFrame);
        };
        rafRef.current = requestAnimationFrame(scanFrame);
      });
    } catch {
      setStatus(
        "Camera unavailable or denied. Upload a QR screenshot instead.",
      );
    }
  }

  return (
    <div className="rounded-lg border border-aegis-border-strong bg-aegis-well p-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-start gap-2.5">
          <QrCodeIcon
            width={16}
            height={16}
            className="mt-0.5 shrink-0 text-aegis-gold"
          />
          <div>
            <p className="text-sm font-medium text-aegis-text">
              QR code decoder
            </p>
            <p className="text-xs text-aegis-muted">
              Decodes URLs and{" "}
              <code className="font-mono text-aegis-gold-soft">upi://pay</code>{" "}
              intents locally before opening.
            </p>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <label className="ui-btn-secondary cursor-pointer">
            <UploadIcon width={14} height={14} />
            Upload image
            <input
              type="file"
              accept="image/png,image/jpeg,image/webp"
              onChange={decodeFromImage}
              className="sr-only"
            />
          </label>
          <button
            type="button"
            onClick={() => (cameraOn ? stopCamera() : void startCamera())}
            className="ui-btn-ghost"
          >
            {cameraOn ? "Stop camera" : "Use camera"}
          </button>
        </div>
      </div>

      {cameraOn && (
        <div className="mt-3 overflow-hidden rounded-lg border border-aegis-border bg-black">
          <video
            ref={videoRef}
            playsInline
            muted
            className="mx-auto max-h-56 w-full object-cover"
          />
        </div>
      )}

      {status && (
        <p className="mt-2.5 text-xs text-aegis-gold-soft">{status}</p>
      )}
      {decoded && (
        <p className="mt-2 break-all rounded-md border border-aegis-border bg-aegis-panel px-3 py-2 font-mono text-xs text-emerald-700 dark:text-emerald-300">
          {decoded}
        </p>
      )}
    </div>
  );
}
