import jsQR from "jsqr";
import { useEffect, useRef, useState, type ChangeEvent } from "react";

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
    setStatus("QR decoded locally — running safety inspection.");
    stopCamera();
    onDecoded(data);
  }

  function decodeFromImage(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
    setStatus("Reading QR code from image…");
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const canvas = document.createElement("canvas");
        canvas.width = img.width;
        canvas.height = img.height;
        const ctx = canvas.getContext("2d");
        if (!ctx) {
          setStatus("Canvas unavailable in this browser.");
          return;
        }
        ctx.drawImage(img, 0, 0);
        const imageData = ctx.getImageData(0, 0, img.width, img.height);
        const result = jsQR(imageData.data, imageData.width, imageData.height);
        if (result?.data) {
          handleDecoded(result.data);
        } else {
          setStatus("No readable QR code found in that image. Try a clearer crop.");
        }
      };
      img.onerror = () => setStatus("Could not load that image file.");
      if (typeof reader.result === "string") img.src = reader.result;
    };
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
      setStatus("Camera permission denied or unavailable. Upload a QR screenshot instead.");
    }
  }

  return (
    <div className="rounded-lg border border-aegis-gold/30 bg-black/70 p-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <p className="font-mono text-xs uppercase tracking-[0.18em] text-aegis-gold">
            QR / Quishing Scanner
          </p>
          <p className="mt-1 text-xs text-aegis-muted">
            Decodes URLs and <code className="text-aegis-gold-soft">upi://pay</code> QR
            codes locally in your browser before you ever open them.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <label className="cursor-pointer rounded-md border border-aegis-gold/40 bg-aegis-gold/10 px-3 py-1.5 font-mono text-[11px] font-semibold text-aegis-gold-soft hover:bg-aegis-gold/20">
            Upload QR Image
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
            className="rounded-md border border-aegis-border px-3 py-1.5 font-mono text-[11px] text-zinc-200 hover:border-aegis-gold/60"
          >
            {cameraOn ? "Stop Camera" : "Scan with Camera"}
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
        <p className="mt-2 font-mono text-[11px] text-aegis-gold-soft">{status}</p>
      )}
      {decoded && (
        <p className="mt-2 break-all rounded border border-aegis-border bg-aegis-panel px-2.5 py-1.5 font-mono text-[11px] text-emerald-300">
          Decoded: {decoded}
        </p>
      )}
    </div>
  );
}
