// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type FormEvent, useRef } from 'react'
import styles from '../pages.module.css'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  Column,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  Field,
  LoadingState,
  Select,
  StatusDot,
  Table,
} from '../../components'
import {
  useBindDirectoryRole,
  useCreateDirectoryUser,
  useDirectoryRoles,
  useDirectoryUsers,
  useUnbindDirectoryRole,
  type DirectoryScope,
  type DirectoryScopedRole,
  type DirectoryUser,
} from '../../api/identity'
import { useHierarchy, type Hierarchy } from '../../api/hierarchy'
import { useAuth } from '../../auth/useAuth'
import { useI18n } from '../../i18n/useI18n'
import { useTask } from '../../lib/useTask'
import { SignInMessage } from './SignInMessage'

/** The branches a role can be delegated to: every org, team and project the
 *  administrator can see, as "type:id" select values. */
function scopeOptions(hierarchy: Hierarchy | undefined) {
  const options = [{ value: '', label: 'Whole tenant' }]
  for (const org of hierarchy?.items ?? []) {
    options.push({ value: `org:${org.id}`, label: `Org ${org.name}` })
    for (const team of org.teams) {
      options.push({ value: `team:${team.id}`, label: `Team ${org.name} / ${team.name}` })
      for (const project of team.projects) {
        options.push({
          value: `project:${project.id}`,
          label: `Project ${org.name} / ${team.name} / ${project.name}`,
        })
      }
    }
  }
  return options
}

function parseScope(value: string): DirectoryScope | undefined {
  const [type, id] = value.split(':')
  if ((type === 'org' || type === 'team' || type === 'project') && id) {
    return { scope_type: type, scope_id: id }
  }
  return undefined
}

const scopeTypeLabel: Record<DirectoryScopedRole['scope_type'], string> = {
  org: 'Org',
  team: 'Team',
  project: 'Project',
}

function scopedRoleLabel(s: DirectoryScopedRole) {
  return `${s.role} · ${scopeTypeLabel[s.scope_type]} ${s.scope_name || s.scope_id}`
}

/** Who may use this tenant, and what each of them may do. */
export function PeopleCard() {
  const { t } = useI18n()
  const { permissions } = useAuth()
  const canWrite = permissions.includes('directory.write')
  const people = useDirectoryUsers()
  const roles = useDirectoryRoles()
  const createPerson = useCreateDirectoryUser()
  const form = useRef<HTMLFormElement>(null)
  useTask('add-person', () => form.current?.querySelector('input')?.focus())
  const bindRole = useBindDirectoryRole()
  const unbindRole = useUnbindDirectoryRole()
  // Delegation targets: a role can be granted tenant-wide or to one branch.
  const hierarchy = useHierarchy()
  const [personEmail, setPersonEmail] = useState('')
  const [personRole, setPersonRole] = useState('viewer')
  const [personScope, setPersonScope] = useState('')
  const [personError, setPersonError] = useState('')
  const [added, setAdded] = useState('')
  // Removing a role is a privilege change: it asks first.
  const [removing, setRemoving] = useState<{
    user: DirectoryUser
    role: string
    scope?: DirectoryScopedRole
  } | null>(null)

  const roleOptions = (roles.data ?? []).map((r) => ({ value: r.slug, label: r.name }))
  const delegationOptions = scopeOptions(hierarchy.data)
  // One form grants a role to an existing person or creates the person with
  // that role: fewer controls in the tab order, one obvious action. A scope
  // delegates the role to one org, team or project instead of the tenant.
  const submitGrant = async (e: FormEvent) => {
    e.preventDefault()
    if (!canWrite) return
    setPersonError('')
    const email = personEmail.trim().toLowerCase()
    if (!email) return
    const scope = parseScope(personScope)
    setAdded('')
    try {
      const existing = (people.data ?? []).find((u) => u.email.toLowerCase() === email)
      if (existing) {
        await bindRole.mutateAsync({ id: existing.id, role: personRole, scope })
      } else if (scope) {
        const created = await createPerson.mutateAsync({ email })
        await bindRole.mutateAsync({ id: created.id, role: personRole, scope })
      } else {
        await createPerson.mutateAsync({ email, role: personRole })
      }
      setPersonEmail('')
      if (!existing) setAdded(email)
    } catch (err) {
      setPersonError(err instanceof Error ? err.message : 'Could not grant the role.')
    }
  }
  const revoke = async (user: DirectoryUser, role: string, scope?: DirectoryScopedRole) => {
    if (!canWrite) return
    setPersonError('')
    try {
      await unbindRole.mutateAsync({
        id: user.id,
        role,
        scope: scope ? { scope_type: scope.scope_type, scope_id: scope.scope_id } : undefined,
      })
    } catch (err) {
      setPersonError(err instanceof Error ? err.message : 'Could not remove the role.')
    }
  }
  const peopleColumns: Column<DirectoryUser>[] = [
    {
      key: 'person',
      header: 'Person',
      render: (u) => (
        <span>
          {u.display_name && u.display_name !== u.email ? <strong>{u.display_name} </strong> : null}
          <code>{u.email}</code>
        </span>
      ),
    },
    {
      key: 'status',
      header: 'Status',
      render: (u) => (
        <StatusDot tone={u.status === 'active' ? 'success' : 'neutral'} label={u.status} />
      ),
    },
    {
      key: 'roles',
      header: 'Roles',
      render: (u) =>
        u.roles.length === 0 && (u.scoped_roles ?? []).length === 0 ? (
          <Badge tone="warning">No role yet</Badge>
        ) : (
          <span className={styles.actions}>
            {u.roles.map((r) => (
              <span key={r}>
                <Badge>{r}</Badge>{' '}
                <Button
                  type="button"
                  size="sm"
                  aria-label={`Remove ${r} from ${u.email}`}
                  disabled={!canWrite}
                  onClick={() => setRemoving({ user: u, role: r })}
                >
                  Remove
                </Button>
              </span>
            ))}
            {(u.scoped_roles ?? []).map((s) => (
              <span key={`${s.role}:${s.scope_type}:${s.scope_id}`}>
                <Badge tone="info">{scopedRoleLabel(s)}</Badge>{' '}
                <Button
                  type="button"
                  size="sm"
                  aria-label={`Remove ${s.role} on ${s.scope_type} ${s.scope_name} from ${u.email}`}
                  disabled={!canWrite}
                  onClick={() => setRemoving({ user: u, role: s.role, scope: s })}
                >
                  Remove
                </Button>
              </span>
            ))}
          </span>
        ),
    },
  ]

  return (
    <Card>
      <CardHeader title={t('people.title')} description={t('people.description')} />
      <CardBody className="flex flex-col gap-4">
        {canWrite ? null : <p className="text-muted-foreground">{t('people.readonly')}</p>}
        <form
          ref={form}
          className="grid items-end gap-3 sm:grid-cols-2 lg:grid-cols-[2fr_1fr_2fr_auto]"
          aria-label="Grant a role"
          onSubmit={(e) => {
            void submitGrant(e)
          }}
        >
          <Field
            label="Teammate email"
            value={personEmail}
            onChange={(e) => setPersonEmail(e.target.value)}
            placeholder="ada@example.com"
            required
          />
          <Select
            label="Role"
            value={personRole}
            onChange={(e) => setPersonRole(e.target.value)}
            options={roleOptions}
          />
          <Select
            label="Scope"
            value={personScope}
            onChange={(e) => setPersonScope(e.target.value)}
            options={delegationOptions}
          />
          <Button
            type="submit"
            variant="primary"
            disabled={
              !canWrite || createPerson.isPending || bindRole.isPending || roleOptions.length === 0
            }
          >
            Grant
          </Button>
        </form>
        <p className="py-2 text-caption text-muted-foreground">{t('people.email.hint')}</p>
        {personError ? (
          <p role="alert" className={styles.editionsLede}>
            {personError}
          </p>
        ) : null}
        {added ? <SignInMessage email={added} onDone={() => setAdded('')} /> : null}
        {hierarchy.isError ? (
          <p className={styles.editionsLede}>
            Orgs, teams and projects could not be loaded, so a role can only be granted to the whole
            tenant until they do.
          </p>
        ) : null}
        {roles.isError ? (
          <ErrorState description="Could not load the tenant's roles; grants are unavailable until they load." />
        ) : null}
        {people.isPending ? (
          <LoadingState label="Loading people…" />
        ) : people.isError ? (
          <ErrorState description="Could not load the tenant's people." />
        ) : (
          <Table
            caption="People & roles"
            columns={peopleColumns}
            rows={people.data ?? []}
            rowKey={(u) => u.id}
            empty={
              <EmptyState
                icon="admin"
                title="No people yet"
                description="Grant a role above, or let your IdP push users and groups over SCIM."
              />
            }
          />
        )}
        <ConfirmDialog
          open={removing !== null}
          title={
            removing
              ? `Remove ${removing.scope ? scopedRoleLabel(removing.scope) : removing.role} from ${removing.user.email}`
              : ''
          }
          confirmLabel="Remove role"
          pending={unbindRole.isPending}
          onClose={() => setRemoving(null)}
          onConfirm={() => {
            if (!removing || !canWrite) return
            void revoke(removing.user, removing.role, removing.scope)
            setRemoving(null)
          }}
        >
          {removing ? (
            <>
              This removes role{' '}
              <strong>{removing.scope ? scopedRoleLabel(removing.scope) : removing.role}</strong>{' '}
              from <strong>{removing.user.email}</strong>.
            </>
          ) : null}
        </ConfirmDialog>
      </CardBody>
    </Card>
  )
}
