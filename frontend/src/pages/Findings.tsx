import { FindingsTable } from '../components/FindingsTable'
import { PageHead } from '../components/ui'
import { useI18n } from '../lib/i18n'
export function Findings() {
  const { t } = useI18n()
  return <><PageHead title={t('findings')} /><FindingsTable /></>
}
