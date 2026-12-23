// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

import { useState } from "react";
import { Button, Field, Modal, Select } from "../../../web/src/components";
import { CommandBlock } from "../../../web/src/components/CommandBlock";
import type { Tenant } from "./TenantPicker";

/** Where the server runs, and what runs a command inside it. */
const PLACES = {
  compose: {
    label: "Docker Compose",
    run: "docker compose --env-file deploy/compose/.env -f deploy/compose/probectl.yml exec control /usr/local/bin/app",
  },
  helm: {
    label: "Kubernetes, with the Helm chart",
    run: `kubectl -n probectl exec -c control "$(kubectl -n probectl get pod -l app.kubernetes.io/component=control -o jsonpath='{.items[0].metadata.name}')" -- /usr/local/bin/app`,
  },
  program: {
    label: "A program on the server",
    run: "probectl-control",
  },
} as const;

const EMAIL = /^[^\s@"'`$\\]+@[^\s@"'`$\\]+$/;

/**
 * What is left to do before a customer can work in a new tenant. The first
 * administrator is named on the server: nobody who is signed in to this console
 * can give themselves a way into a customer's data.
 */
export function TenantSetup({
  tenant,
  onBrand,
  onClose,
}: {
  tenant: Tenant;
  /** Absent for those who may not change a brand. */
  onBrand?: () => void;
  onClose: () => void;
}) {
  const [place, setPlace] = useState<keyof typeof PLACES>("compose");
  const [email, setEmail] = useState("");
  const named = EMAIL.test(email.trim());
  return (
    <Modal open title={`Set up ${tenant.name}`} onClose={onClose}>
      <ol className="flex list-decimal flex-col gap-4 ps-5">
        {onBrand ? (
          <li>
            <p className="pb-2">
              Give it the customer's name, logo, color and address.
            </p>
            <Button size="sm" onClick={onBrand}>
              Brand it
            </Button>
          </li>
        ) : null}
        <li>
          <div className="flex flex-col gap-3">
            <p>
              Name the customer's first administrator. That happens on the
              server, because nobody who is signed in here may open a way into a
              customer's data.
            </p>
            <Field
              label="Their email"
              type="email"
              value={email}
              placeholder="ada@acme.example"
              hint="The address they sign in with at your identity provider."
              onChange={(event) => setEmail(event.target.value)}
            />
            <Select
              label="How probectl runs"
              value={place}
              onChange={(event) =>
                setPlace(event.target.value as keyof typeof PLACES)
              }
              options={Object.entries(PLACES).map(([value, { label }]) => ({
                value,
                label,
              }))}
            />
            <CommandBlock
              label="Run this on the server"
              code={`${PLACES[place].run} bootstrap-admin -tenant ${tenant.id} -email ${named ? email.trim() : "<their email>"}`}
            />
          </div>
        </li>
        <li>
          <p className="pb-2">
            Send them this address. Once they have a domain of their own, it is
            that one.
          </p>
          <CommandBlock
            label="Where they sign in"
            code={`${window.location.origin}/ui/?login_tenant=${tenant.id}`}
          />
        </li>
        <li>
          The rest is theirs: colleagues under Admin, Identity &amp; access, and
          agents under Admin, Agents &amp; collectors.
        </li>
      </ol>
    </Modal>
  );
}
