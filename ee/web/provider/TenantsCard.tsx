// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

import { useCallback, useMemo, useState, type FormEvent } from "react";
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  EmptyState,
  Field,
  LoadingState,
  Select,
  StatusDot,
  Table,
  type Column,
} from "../../../web/src/components";
import styles from "./ProviderConsole.module.css";
import { TenantBrandEditor } from "./TenantBrandEditor";
import { useTenants, type Tenant } from "./TenantPicker";
import { TenantSetup } from "./TenantSetup";

export type ProviderAPI = <T>(
  method: string,
  path: string,
  body?: unknown,
) => Promise<T>;

/** A short name for addresses and commands, out of a customer's name. */
export function shortNameFor(name: string): string {
  return name
    .normalize("NFKD")
    .toLowerCase()
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[^a-z0-9]+/g, "-")
    .slice(0, 40)
    .replace(/^-+|-+$/g, "");
}

type TenantAction = "suspend" | "resume" | "offboard";

export function TenantsCard({
  readOnly,
  isAdmin = false,
  isolationOnly = false,
  api,
}: {
  readOnly: boolean;
  isAdmin?: boolean;
  // Enterprise isolation admin: customer branding is MSP-only (G6).
  isolationOnly?: boolean;
  api: ProviderAPI;
}) {
  const [error, setError] = useState("");
  // The short name follows the customer's name until somebody writes one.
  const [typedSlug, setTypedSlug] = useState("");
  const [name, setName] = useState("");
  const slug = typedSlug || shortNameFor(name);
  const [isolation, setIsolation] = useState("pooled");
  const [residency, setResidency] = useState("");
  // UX-005: offboard stops access and frees a licensed slot, so it is gated
  // behind a typed-slug confirmation rather than a one-click button.
  const [confirmTenant, setConfirmTenant] = useState<Tenant | null>(null);
  const [confirmText, setConfirmText] = useState("");
  const [brandTenant, setBrandTenant] = useState<Tenant | null>(null);
  const [setupTenant, setSetupTenant] = useState<Tenant | null>(null);

  const tenantsQuery = useTenants();
  const tenants = useMemo(
    () => (tenantsQuery.data ? (tenantsQuery.data.items ?? []) : null),
    [tenantsQuery.data],
  );
  const loadError = tenantsQuery.error
    ? (tenantsQuery.error as Error).message
    : "";
  const { refetch: refetchTenants } = tenantsQuery;
  const load = useCallback(() => {
    void refetchTenants();
  }, [refetchTenants]);

  const provision = async (e: FormEvent) => {
    e.preventDefault();
    setError("");
    try {
      const created = await api<Tenant>("POST", "/provider/v1/tenants", {
        slug,
        name,
        isolation_model: isolation,
        residency: isolation === "pooled" ? "" : residency,
      });
      setTypedSlug("");
      setName("");
      setResidency("");
      load();
      if (created?.id && created.status === "active") setSetupTenant(created);
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const act = async (id: string, action: TenantAction) => {
    setError("");
    try {
      await api(
        "POST",
        `/provider/v1/tenants/${encodeURIComponent(id)}/${action}`,
      );
      load();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const beginOffboard = (tenant: Tenant) => {
    setConfirmText("");
    setConfirmTenant(tenant);
  };

  const confirmOffboard = async () => {
    const t = confirmTenant;
    if (!t || confirmText !== t.slug) return;
    setConfirmTenant(null);
    setConfirmText("");
    await act(t.id, "offboard");
  };

  const columns = tenantColumns({
    readOnly,
    onAction: act,
    onOffboard: beginOffboard,
    onBrand: isAdmin && !isolationOnly ? setBrandTenant : undefined,
    onSetup: setSetupTenant,
  });

  return (
    <Card>
      <CardHeader
        title="Tenants"
        description="Lifecycle metadata only. Suspension blocks the tenant's users at the API; data and ingestion are untouched. Offboarding is status-only for every isolation model: access stops and the band slot is freed, while the tenant's stores, siloed or pooled, stay for the verifiable-deletion flow."
      />
      <CardBody>
        {tenants === null ? (
          <LoadingState label="Loading tenants…" />
        ) : (
          <>
            <TenantProvisionForm
              readOnly={readOnly}
              slug={slug}
              name={name}
              isolation={isolation}
              residency={residency}
              onSubmit={provision}
              onSlug={setTypedSlug}
              onName={setName}
              onIsolation={setIsolation}
              onResidency={setResidency}
            />
            {error || loadError ? (
              <p role="alert" className={styles.note}>
                {error || loadError}
              </p>
            ) : null}
            <TenantInventoryTable tenants={tenants} columns={columns} />
            {setupTenant ? (
              <TenantSetup
                tenant={setupTenant}
                onBrand={
                  isAdmin && !isolationOnly && !readOnly
                    ? () => {
                        setBrandTenant(setupTenant);
                        setSetupTenant(null);
                      }
                    : undefined
                }
                onClose={() => setSetupTenant(null)}
              />
            ) : null}
            {brandTenant ? (
              <TenantBrandEditor
                key={brandTenant.id}
                tenant={brandTenant}
                readOnly={readOnly}
                onClose={() => setBrandTenant(null)}
              />
            ) : null}
            <OffboardConfirm
              tenant={confirmTenant}
              confirmText={confirmText}
              readOnly={readOnly}
              onConfirmText={setConfirmText}
              onConfirm={confirmOffboard}
              onCancel={() => {
                setConfirmTenant(null);
                setConfirmText("");
              }}
            />
          </>
        )}
      </CardBody>
    </Card>
  );
}

/** What each isolation model means, in one line. */
const ISOLATION = {
  pooled: "Shares the databases, which keep its rows apart.",
  siloed:
    "Tables of its own for settings, a database of its own for measurements.",
  hybrid:
    "Shares the tables for settings, a database of its own for measurements.",
};

function TenantProvisionForm({
  readOnly,
  slug,
  name,
  isolation,
  residency,
  onSubmit,
  onSlug,
  onName,
  onIsolation,
  onResidency,
}: {
  readOnly: boolean;
  slug: string;
  name: string;
  isolation: string;
  residency: string;
  onSubmit: (e: FormEvent) => void;
  onSlug: (value: string) => void;
  onName: (value: string) => void;
  onIsolation: (value: string) => void;
  onResidency: (value: string) => void;
}) {
  return (
    <form className={styles.row} onSubmit={onSubmit}>
      <span className={styles.grow}>
        <Field
          label="Display name"
          value={name}
          onChange={(e) => onName(e.target.value)}
          placeholder="Acme Industries"
          required
          disabled={readOnly}
        />
      </span>
      <span className={styles.grow}>
        <Field
          label="New tenant slug"
          value={slug}
          onChange={(e) => onSlug(e.target.value)}
          placeholder="acme"
          required
          disabled={readOnly}
        />
      </span>
      <Select
        label="Isolation"
        value={isolation}
        onChange={(e) => onIsolation(e.target.value)}
        disabled={readOnly}
        options={[
          { value: "pooled", label: "pooled (default)" },
          { value: "siloed", label: "siloed" },
          { value: "hybrid", label: "hybrid" },
        ]}
      />
      {isolation !== "pooled" ? (
        <span className={styles.grow}>
          <Field
            label="Residency (data plane, optional)"
            value={residency}
            onChange={(e) => onResidency(e.target.value)}
            placeholder="eu"
            disabled={readOnly}
          />
        </span>
      ) : null}
      <Button type="submit" variant="primary" disabled={readOnly}>
        Provision
      </Button>
      <p className={styles.formNote} role="status">
        {ISOLATION[isolation as keyof typeof ISOLATION]} The slug is a short
        name for commands and exports, and it stays.
      </p>
    </form>
  );
}

function TenantInventoryTable({
  tenants,
  columns,
}: {
  tenants: Tenant[];
  columns: Column<Tenant>[];
}) {
  return (
    <Table
      caption="Tenant inventory"
      columns={columns}
      rows={tenants}
      rowKey={(t) => t.id}
      empty={
        <EmptyState
          icon="admin"
          title="No tenants"
          description="Provision the first tenant above."
        />
      }
    />
  );
}

function OffboardConfirm({
  tenant,
  confirmText,
  readOnly,
  onConfirmText,
  onConfirm,
  onCancel,
}: {
  tenant: Tenant | null;
  confirmText: string;
  readOnly: boolean;
  onConfirmText: (value: string) => void;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  if (!tenant) return null;
  return (
    <div
      role="alertdialog"
      aria-label="Confirm offboard"
      className={styles.note}
    >
      <p>
        Offboarding <strong>{tenant.name}</strong> stops access and frees its
        licensed-band slot. Data and isolated stores remain until the separate
        verifiable deletion flow. Type the slug <code>{tenant.slug}</code> to
        confirm.
      </p>
      <span className={styles.row}>
        <span className={styles.grow}>
          <Field
            label="Tenant slug"
            value={confirmText}
            onChange={(e) => onConfirmText(e.target.value)}
            placeholder={tenant.slug}
            disabled={readOnly}
          />
        </span>
        <Button
          variant="danger"
          disabled={readOnly || confirmText !== tenant.slug}
          onClick={onConfirm}
        >
          Offboard {tenant.slug}
        </Button>
        <Button variant="secondary" onClick={onCancel}>
          Cancel
        </Button>
      </span>
    </div>
  );
}

function tenantColumns({
  readOnly,
  onAction,
  onOffboard,
  onBrand,
  onSetup,
}: {
  readOnly: boolean;
  onAction: (id: string, action: TenantAction) => void;
  onOffboard: (tenant: Tenant) => void;
  onBrand?: (tenant: Tenant) => void;
  onSetup: (tenant: Tenant) => void;
}): Column<Tenant>[] {
  return [
    { key: "slug", header: "Slug", render: (t) => <code>{t.slug}</code> },
    { key: "name", header: "Name", render: (t) => t.name },
    {
      key: "isolation",
      header: "Isolation",
      render: (t) => (
        <>
          <Badge
            tone={
              t.isolation_model === "siloed"
                ? "accent"
                : t.isolation_model === "hybrid"
                  ? "info"
                  : "neutral"
            }
          >
            {t.isolation_model || "pooled"}
          </Badge>
          {t.residency ? <> {t.residency}</> : null}
        </>
      ),
    },
    {
      key: "status",
      header: "Status",
      render: (t) =>
        t.status === "active" ? (
          <StatusDot tone="success" label="Active" />
        ) : t.status === "suspended" ? (
          <StatusDot tone="danger" label="Suspended" />
        ) : (
          <StatusDot tone="neutral" label={t.status} />
        ),
    },
    {
      key: "actions",
      header: "Lifecycle",
      render: (t) => (
        <span className={styles.actions}>
          {t.status === "active" ? (
            <Button
              size="sm"
              variant="secondary"
              aria-label={`Set up ${t.name}`}
              onClick={() => onSetup(t)}
            >
              Set up
            </Button>
          ) : null}
          {onBrand && (t.status === "active" || t.status === "suspended") ? (
            <Button
              size="sm"
              variant="secondary"
              aria-label={`Brand ${t.name}`}
              onClick={() => onBrand(t)}
            >
              Brand
            </Button>
          ) : null}
          {t.status === "active" ? (
            <Button
              size="sm"
              variant="secondary"
              disabled={readOnly}
              onClick={() => onAction(t.id, "suspend")}
            >
              Suspend
            </Button>
          ) : null}
          {t.status === "suspended" ? (
            <Button
              size="sm"
              variant="secondary"
              disabled={readOnly}
              onClick={() => onAction(t.id, "resume")}
            >
              Resume
            </Button>
          ) : null}
          {t.status === "active" || t.status === "suspended" ? (
            <Button
              size="sm"
              variant="danger"
              disabled={readOnly}
              onClick={() => onOffboard(t)}
            >
              Offboard…
            </Button>
          ) : null}
        </span>
      ),
    },
  ];
}
