import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdir, readdir, rename, rm, stat, writeFile } from 'node:fs/promises'
import { basename, dirname, join, resolve } from 'node:path'
import { createInterface } from 'node:readline'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { renderBriefWhiteModel, renderFullWhiteModel } from './render-model.mjs'

const REPORTS_DIR = fileURLToPath(new URL('.', import.meta.url))
const PYTHON = process.env.REPORT_PYTHON || 'python3'

async function* jsonFiles(dir, output, depth = 0) {
  if (depth > 20) throw new Error('Przekroczono głębokość katalogów.')
  for (const entry of (await readdir(dir, { withFileTypes: true })).sort((a, b) => a.name.localeCompare(b.name))) {
    const path = join(dir, entry.name)
    if (resolve(path) === output) continue
    if (entry.isDirectory()) yield* jsonFiles(path, output, depth + 1)
    else if (entry.isFile() && entry.name.endsWith('.json') && entry.name !== 'manifest.json') yield path
  }
}

const slug = value =>
  value
    .toLowerCase()
    .normalize('NFKD')
    .replace(/\p{Mark}/gu, '')
    .replace(/[^a-z0-9.-]+/g, '-')
    .replace(/^[.-]+|[.-]+$/g, '')
    .slice(0, 150) || 'strona'

async function atomic(path, data) {
  const tmp = `${path}.${process.pid}.tmp`
  try {
    await writeFile(tmp, data, { mode: 0o600 })
    await rename(tmp, path)
  } finally {
    await rm(tmp, { force: true })
  }
}

function runBatchRegister(databaseDir, entries) {
  if (!entries.length) return Promise.resolve()
  return new Promise((resolvePromise, reject) => {
    const proc = spawn(PYTHON, ['prepare.py', '--register-batch', databaseDir], {
      cwd: REPORTS_DIR,
      stdio: ['pipe', 'ignore', 'pipe'],
      windowsHide: true,
    })
    let err = ''
    proc.stderr.on('data', chunk => {
      if (err.length < 2000) err += chunk.toString()
    })
    proc.on('error', () => reject(new Error('Nie można uruchomić procesu rejestracji raportów.')))
    proc.on('close', code => {
      if (code === 0) resolvePromise()
      else reject(new Error(`Rejestracja raportów zakończyła się błędem. ${err.slice(0, 250)}`))
    })
    proc.stdin.end(entries.map(([scanId, pdfPath]) => `${scanId}\t${pdfPath}`).join('\n') + '\n')
  })
}

async function resolveDatabaseDir(explicitDir, filePath, output) {
  if (explicitDir) return resolve(explicitDir)
  const batch = dirname(resolve(filePath))
  const resultsDir = dirname(batch)
  if (basename(batch).startsWith('batch-') && resultsDir === dirname(output)) {
    const database = await stat(join(resultsDir, 'scans.sqlite3')).catch(error => {
      if (error.code !== 'ENOENT') throw error
    })
    if (database?.isFile()) return resultsDir
  }
  return null
}

async function main() {
  const { values } = parseArgs({
    options: {
      input: { type: 'string' },
      output: { type: 'string' },
      'database-dir': { type: 'string' },
      'brief-white': { type: 'boolean' },
      help: { type: 'boolean' },
    },
  })
  const briefWhite = Boolean(values['brief-white'] || values.briefWhite || process.argv.includes('--brief-white'))
  if (values.help) {
    console.log('node reports/generate.mjs --input KATALOG_JSON --output KATALOG_PDF [--database-dir KATALOG_SKANOW] [--brief-white]')
    return
  }
  if (!values.input || !values.output) throw new Error('Podaj --input oraz --output.')

  const output = resolve(values.output)
  if (output === resolve(values.input)) throw new Error('Katalog wynikowy musi różnić się od wejściowego.')
  await mkdir(output, { recursive: true })

  const paths = []
  for await (const path of jsonFiles(values.input, output)) {
    if (paths.length >= 10000) throw new Error('Przekroczono limit 10000 plików.')
    paths.push(resolve(path))
  }

  if (!paths.length) {
    console.log(briefWhite ? 'Zapisane raporty: 0. Pominięte: 0. Błędy: 0.' : 'Zapisane raporty: 0. Błędy: 0.')
    process.exitCode = 1
    return
  }

  const prepareArgs = briefWhite ? ['prepare.py', '--batch', '--brief-white'] : ['prepare.py', '--batch']
  const prep = spawn(PYTHON, prepareArgs, {
    cwd: REPORTS_DIR,
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true,
  })
  let prepErr = ''
  prep.stderr.on('data', chunk => {
    if (prepErr.length < 2000) prepErr += chunk.toString()
  })
  prep.stdin.on('error', () => {})
  prep.stdin.end(paths.join('\n') + '\n')

  const rl = createInterface({ input: prep.stdout, crlfDelay: Infinity })
  let generated = 0
  let failed = 0
  let skipped = 0
  const registrations = new Map()

  for await (const line of rl) {
    if (!line.trim()) continue
    const item = JSON.parse(line)
    if (item.skip) continue
    let sourceId = createHash('sha256').update(item.path).digest('hex').slice(0, 16)
    if (item.error) {
      failed++
      console.error(`${sourceId}: ${item.error}`)
      continue
    }
    try {
      const model = item.model
      sourceId = model.metadata.report_id
      const cveCount = Array.isArray(model.brief_cves?.items) ? model.brief_cves.items.length : 0
      if (briefWhite && !cveCount) {
        console.log(`${model.metadata.domain} — pominięto: brak kwalifikujących się CVE`)
        skipped++
        continue
      }
      const date = model.metadata.scanned_at?.slice(0, 10) || 'brak-daty'
      const stem = `${slug(model.metadata.domain)}--${date}`
      const contentId = model.diagnostics.source_digest.slice(0, 12)
      const baseName = `${stem}--${contentId}--analiza`
      const outputName = briefWhite ? `${baseName}--brief-white.pdf` : `${baseName}--full-white.pdf`
      const destination = join(output, outputName)
      const pdf = briefWhite ? await renderBriefWhiteModel(model) : await renderFullWhiteModel(model)
      await atomic(destination, pdf)

      const dbDir = await resolveDatabaseDir(values['database-dir'], item.path, output)
      if (dbDir) {
        if (!registrations.has(dbDir)) registrations.set(dbDir, [])
        registrations.get(dbDir).push([item.scan_id, destination])
      }

      for (const warning of model.diagnostics.warnings) console.error(`${sourceId}: ${warning}`)
      const cveStatus = briefWhite ? `; CVE: ${cveCount} wybranych` : ''
      console.log(`[${++generated}] ${outputName}${cveStatus}`)
    } catch (error) {
      failed++
      console.error(`${sourceId}: ${error.message}`)
    }
  }

  const exitCode = await new Promise((resolvePromise, reject) => {
    prep.on('error', () => reject(new Error('Nie można uruchomić procesu przygotowania danych (Python 3).')))
    prep.on('close', code => resolvePromise(code))
  })
  if (exitCode !== 0) {
    throw new Error(`Proces przygotowania raportów zakończył się błędem. ${prepErr.slice(0, 250)}`)
  }

  for (const [dbDir, entries] of registrations) {
    await runBatchRegister(dbDir, entries)
  }

  if (briefWhite) console.log(`Zapisane raporty: ${generated}. Pominięte: ${skipped}. Błędy: ${failed}.`)
  else console.log(`Zapisane raporty: ${generated}. Błędy: ${failed}.`)
  if (failed || (!generated && !skipped)) process.exitCode = 1
}

main().catch(error => {
  console.error(error.message)
  process.exitCode = 1
})
