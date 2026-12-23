// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState } from 'react'
import { Link } from 'react-router-dom'
import type { Test } from '../api/tests'
import { Modal, Select } from '../components'
import { CommandBlock } from '../components/CommandBlock'
import { useI18n } from '../i18n/useI18n'
import { testAsCode } from './codeExport'
import { defaultControlPlaneURL } from './enrollment'
import { testAsCall, testAsTerraform } from './testCode'

const FORMS = ['terraform', 'api', 'yaml'] as const

/** One test to keep in a repository: for Terraform, as an API call, or as YAML. */
export function TestAsCode({ test, onClose }: { test: Test; onClose: () => void }) {
  const { t } = useI18n()
  const [form, setForm] = useState<(typeof FORMS)[number]>('terraform')
  const code = {
    terraform: () => testAsTerraform(test),
    api: () => testAsCall(test, defaultControlPlaneURL()),
    yaml: () => testAsCode(test),
  }[form]()
  return (
    <Modal open onClose={onClose} title={t('testCode.title', { name: test.name })}>
      <div className="flex flex-col gap-4">
        <Select
          label={t('testCode.form')}
          value={form}
          options={FORMS.map((value) => ({ value, label: t(`testCode.form.${value}`) }))}
          onChange={(event) => setForm(event.target.value as typeof form)}
        />
        <p>
          {t(`testCode.hint.${form}`)}{' '}
          {form === 'yaml' ? null : <Link to="/admin?section=identity">{t('testCode.token')}</Link>}
        </p>
        <CommandBlock label={t(`testCode.form.${form}`)} code={code} />
      </div>
    </Modal>
  )
}
