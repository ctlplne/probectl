// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

/** The two color tokens that a customer's main color sets: buttons, and the text on them. */
const FILL = "--primary";
const TEXT = "--primary-foreground";

/** "#0066cc" as the bare HSL triplet that the stylesheet takes: "210 100% 40%". */
function triplet(hex: string): string {
  const [r, g, b] = rgb(hex);
  const max = Math.max(r, g, b);
  const min = Math.min(r, g, b);
  const light = (max + min) / 2;
  const spread = max - min;
  if (spread === 0) return `0 0% ${percent(light)}%`;
  const saturation = spread / (1 - Math.abs(2 * light - 1));
  const sector =
    max === r
      ? ((g - b) / spread + 6) % 6
      : max === g
        ? (b - r) / spread + 2
        : (r - g) / spread + 4;
  return `${Math.round(sector * 60) % 360} ${percent(saturation)}% ${percent(light)}%`;
}

/** The palette with this main color. The text on it is black or white, whichever reads better. */
export function withMainColor(
  colors: Record<string, string>,
  hex: string,
): Record<string, string> {
  const [r, g, b] = rgb(hex).map((part) =>
    part <= 0.04045 ? part / 12.92 : ((part + 0.055) / 1.055) ** 2.4,
  );
  const luminance = 0.2126 * r + 0.7152 * g + 0.0722 * b;
  // Contrast with white is 1.05 / (L + 0.05), with black (L + 0.05) / 0.05.
  const white = 1.05 / (luminance + 0.05) >= (luminance + 0.05) / 0.05;
  return {
    ...colors,
    [FILL]: triplet(hex),
    [TEXT]: white ? "0 0% 100%" : "0 0% 0%",
  };
}

/** The palette with probectl's own main color. */
export function withoutMainColor(
  colors: Record<string, string>,
): Record<string, string> {
  return Object.fromEntries(
    Object.entries(colors).filter(([name]) => name !== FILL && name !== TEXT),
  );
}

/** The main color of a palette for a color field, when it sets one. */
export function mainColor(colors: Record<string, string>): string | undefined {
  const parts = /^(\d+(?:\.\d+)?) (\d+(?:\.\d+)?)% (\d+(?:\.\d+)?)%/.exec(
    colors[FILL] ?? "",
  );
  if (!parts) return undefined;
  const [hue, saturation, light] = [
    Number(parts[1]) / 30,
    Number(parts[2]) / 100,
    Number(parts[3]) / 100,
  ];
  const strength = saturation * Math.min(light, 1 - light);
  const part = (offset: number) => {
    const at = (offset + hue) % 12;
    const value = light - strength * Math.max(-1, Math.min(at - 3, 9 - at, 1));
    return Math.round(value * 255)
      .toString(16)
      .padStart(2, "0");
  };
  return `#${part(0)}${part(8)}${part(4)}`;
}

const percent = (share: number) => Math.round(share * 100);

function rgb(hex: string): [number, number, number] {
  const value = Number.parseInt(hex.slice(1), 16);
  return [
    ((value >> 16) & 255) / 255,
    ((value >> 8) & 255) / 255,
    (value & 255) / 255,
  ];
}
