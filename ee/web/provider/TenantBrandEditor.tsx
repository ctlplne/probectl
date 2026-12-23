// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

import { useEffect, useState, type FormEvent } from "react";
import { Button, Field, TextArea } from "../../../web/src/components";
import { mainColor, withMainColor, withoutMainColor } from "./brandColor";
import { providerResponse } from "./providerData";
import styles from "./ProviderConsole.module.css";

type Brand = {
  name: string;
  domain?: string;
  logo_data_uri?: string;
  colors?: Record<string, string>;
};

function readLogo(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === "string") resolve(reader.result);
      else reject(new Error("Could not read the PNG logo."));
    };
    reader.onerror = () => reject(new Error("Could not read the PNG logo."));
    reader.readAsDataURL(file);
  });
}

/** The palette that the text holds, or nothing when it is none. */
function paletteOf(text: string): Record<string, string> | undefined {
  try {
    const colors: unknown = JSON.parse(text);
    return colors &&
      typeof colors === "object" &&
      !Array.isArray(colors) &&
      Object.values(colors).every((value) => typeof value === "string")
      ? (colors as Record<string, string>)
      : undefined;
  } catch {
    return undefined;
  }
}

export function TenantBrandEditor({
  tenant,
  readOnly,
  onClose,
}: {
  tenant: { id: string; name: string };
  readOnly: boolean;
  onClose: () => void;
}) {
  const path = `/provider/v1/tenants/${encodeURIComponent(tenant.id)}/brand`;
  const [brand, setBrand] = useState<Brand>({ name: "" });
  const [palette, setPalette] = useState("{}");
  const [revision, setRevision] = useState("");
  const [attempt, setAttempt] = useState(0);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  useEffect(() => {
    let cancelled = false;
    providerResponse("GET", path)
      .then(async (response) => {
        const loaded = (await response.json()) as Brand;
        const etag = response.headers.get("ETag");
        if (!etag) throw new Error("The saved brand has no revision.");
        if (cancelled) return;
        setBrand(loaded);
        setPalette(JSON.stringify(loaded.colors ?? {}, null, 2));
        setRevision(etag);
      })
      .catch((err: Error) => {
        if (!cancelled) setError(err.message);
      })
      .finally(() => {
        if (!cancelled) setBusy(false);
      });
    return () => {
      cancelled = true;
    };
  }, [path, attempt]);

  const colors = paletteOf(palette);
  const setColors = (next: Record<string, string>) =>
    setPalette(JSON.stringify(next, null, 2));

  async function save(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!revision || readOnly || busy) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      if (new TextEncoder().encode(brand.name.trim()).byteLength > 120) {
        throw new Error("Product name must be at most 120 UTF-8 bytes.");
      }
      if (!colors) {
        throw new Error(
          "Use a JSON object of color tokens and plain HSL values.",
        );
      }
      const response = await providerResponse(
        "PUT",
        path,
        { ...brand, colors },
        { "If-Match": revision },
      );
      const saved = (await response.json()) as Brand;
      setRevision(response.headers.get("ETag") ?? "");
      setBrand(saved);
      setPalette(JSON.stringify(saved.colors ?? {}, null, 2));
      setMessage("Customer brand saved.");
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function chooseLogo(file?: File) {
    if (!file) return;
    if (file.type !== "image/png" || file.size > 32 * 1024) {
      setError("Choose a PNG of 32 KiB or less.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const logo = await readLogo(file);
      setBrand((previous) => ({ ...previous, logo_data_uri: logo }));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const locked = busy || !revision || readOnly;
  const main = colors && mainColor(colors);
  return (
    <form
      className={styles.taskStack}
      onSubmit={save}
      aria-label={`Brand for ${tenant.name}`}
    >
      <h3>{tenant.name} brand</h3>
      <Field
        label="Product name"
        maxLength={120}
        value={brand.name}
        disabled={locked}
        onChange={(e) => setBrand({ ...brand, name: e.target.value })}
      />
      <Field
        label="Custom domain"
        maxLength={253}
        value={brand.domain ?? ""}
        disabled={locked}
        placeholder="network.acme.example"
        hint="Optional. Its name must lead to this server, and the server needs a certificate for it."
        onChange={(e) => setBrand({ ...brand, domain: e.target.value })}
      />
      <Field
        label="Logo PNG"
        type="file"
        accept="image/png"
        disabled={locked}
        hint="Up to 32 KiB, and 512 by 512 pixels."
        onChange={(e) => void chooseLogo(e.target.files?.[0])}
      />
      {brand.logo_data_uri ? (
        <div className={styles.row}>
          <img
            src={brand.logo_data_uri}
            alt="The logo"
            className={styles.logo}
          />
          <Button
            type="button"
            disabled={locked}
            onClick={() => setBrand({ ...brand, logo_data_uri: "" })}
          >
            Remove logo
          </Button>
        </div>
      ) : null}
      <Field
        label="Main color"
        type="color"
        value={main ?? "#8e460b"}
        disabled={locked || !colors}
        hint={
          main
            ? "For buttons. The text on them turns black or white, whichever reads better."
            : "For buttons. It is probectl's own until you choose one."
        }
        onChange={(e) => setColors(withMainColor(colors ?? {}, e.target.value))}
      />
      {main ? (
        <div>
          <Button
            type="button"
            disabled={locked}
            onClick={() => setColors(withoutMainColor(colors ?? {}))}
          >
            Back to probectl's color
          </Button>
        </div>
      ) : null}
      <details>
        <summary>All colors, for a complete palette</summary>
        <TextArea
          label="Color overrides"
          value={palette}
          disabled={locked}
          onChange={(e) => setPalette(e.target.value)}
        />
      </details>
      {error ? <p role="alert">{error}</p> : null}
      {message ? <p role="status">{message}</p> : null}
      <div className={styles.row}>
        <Button type="submit" variant="primary" disabled={locked}>
          Save brand
        </Button>
        <Button
          type="button"
          disabled={busy}
          onClick={() => {
            setError("");
            setMessage("");
            setRevision("");
            setBusy(true);
            setAttempt((current) => current + 1);
          }}
        >
          Reload saved brand
        </Button>
        <Button type="button" onClick={onClose}>
          Close brand editor
        </Button>
      </div>
    </form>
  );
}
