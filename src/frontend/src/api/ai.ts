import http from './http'

const AI_TIMEOUT = 120_000

export interface AiProviderConfig {
  enabled: boolean
  baseUrl: string
  model: string
  authType?: 'BEARER' | 'API_KEY'
  extraHeaders?: string
  apiKeyMasked: string
  apiKeyConfigured: boolean
  envFallback: boolean
  ready: boolean
  resolvedEndpoint?: string
}

export interface InterpretResult {
  summary?: string
  risk?: string
  howToFix?: string
  falsePositiveHint?: string
  remediationDraft?: string
}

export interface NoticeExtractResult {
  regNo?: string
  title?: string
  agency?: string
  sourceType?: string
  docNo?: string
  noticeName?: string
  issuedAt?: string
  cveId?: string
  cnvdId?: string
  cnnvdId?: string
  vendorVulnId?: string
  severity?: string
  vulnType?: string
  affectedComponent?: string
  affectedVersionRange?: string
  investigateDeadline?: string
  fixDeadline?: string
  applyYear?: number | null
  batchLabel?: string
  investigateScope?: string
  remediationReq?: string
  referenceUrl?: string
  confidenceNote?: string
  items?: NoticeExtractResult[]
  itemCount?: number
}

export interface AiSuggestion<T = Record<string, unknown>> {
  id: number
  feature: string
  status: string
  targetType: string
  targetId?: number
  sourceName?: string
  model?: string
  fallback: boolean
  result: T
  acceptedFields?: string
  createdAt?: string
  resolvedAt?: string
}

export function getAiStatus() {
  return http.get<{ enabled: boolean }>('/ai/status')
}

export function getAiConfig() {
  return http.get<AiProviderConfig>('/ai/config')
}

export function updateAiConfig(body: {
  enabled?: boolean
  baseUrl?: string
  model?: string
  apiKey?: string
  authType?: string
  extraHeaders?: string
}) {
  return http.put<AiProviderConfig>('/ai/config', body)
}

export function testAiConfig(body: {
  baseUrl?: string
  model?: string
  apiKey?: string
  authType?: string
  extraHeaders?: string
}) {
  return http.post<{
    ok: boolean
    endpoint?: string
    httpStatus?: number
    latencyMs?: number
    model?: string
    authType?: string
    message?: string
  }>('/ai/config/test', body, { timeout: 45_000 })
}

export function getLatestInterpret(vulnId: number) {
  return http.get<AiSuggestion<InterpretResult> | Record<string, never>>(
    `/ai/vulnerabilities/${vulnId}/interpret`,
  )
}

export function generateInterpret(vulnId: number) {
  return http.post<AiSuggestion<InterpretResult>>(`/ai/vulnerabilities/${vulnId}/interpret`, {}, {
    timeout: AI_TIMEOUT,
  })
}

export function acceptInterpret(
  suggestionId: number,
  body: { applyDescription?: boolean; applyImpact?: boolean; applyRemediation?: boolean },
) {
  return http.post<AiSuggestion<InterpretResult>>(`/ai/suggestions/${suggestionId}/accept`, body, {
    timeout: AI_TIMEOUT,
  })
}

export function extractRegulatoryNotice(file?: File | null, text?: string) {
  const fd = new FormData()
  if (file) fd.append('file', file)
  if (text && text.trim()) fd.append('text', text.trim())
  return http.post<AiSuggestion<NoticeExtractResult>>('/ai/regulatory/extract', fd, {
    timeout: AI_TIMEOUT,
  })
}

export interface AiPromptPlaceholder {
  key: string
  label: string
}

export interface AiPromptItem {
  id: string
  purposeCode: string
  purposeName: string
  description?: string
  sourceTypeId?: number | null
  sourceTypeCode?: string | null
  sourceTypeName: string
  name: string
  builtin: boolean
  systemPrompt: string
  userTemplate: string
  recommendedSystemPrompt?: string
  recommendedUserTemplate?: string
  customized: boolean
  placeholders: AiPromptPlaceholder[]
  updatedAt?: string | null
}

export interface AiPromptPurpose {
  code: string
  name: string
  description?: string
  supportsSourceTypes?: boolean
}

export interface AiPromptSourceType {
  id: number
  code: string
  name: string
  recommendedSystemPrompt?: string
  recommendedUserTemplate?: string
  placeholders?: AiPromptPlaceholder[]
}

export interface AiPromptCatalog {
  items: AiPromptItem[]
  purposes: AiPromptPurpose[]
  sourceTypes: AiPromptSourceType[]
}

export function listAiPrompts() {
  return http.get<AiPromptCatalog>('/ai/prompts')
}

export function createAiPrompt(body: {
  purposeCode: string
  sourceTypeId: number
  systemPrompt?: string
  userTemplate?: string
}) {
  return http.post<AiPromptCatalog>('/ai/prompts', body)
}

export function updateAiPrompt(
  code: string,
  body: { systemPrompt: string; userTemplate: string },
  sourceTypeId?: number | null,
) {
  const q = sourceTypeId != null ? `?sourceTypeId=${sourceTypeId}` : ''
  return http.put<AiPromptCatalog>(`/ai/prompts/${code}${q}`, body)
}

export function resetAiPrompt(code: string, sourceTypeId?: number | null) {
  const q = sourceTypeId != null ? `?sourceTypeId=${sourceTypeId}` : ''
  return http.post<AiPromptCatalog>(`/ai/prompts/${code}/reset${q}`)
}

export function deleteAiPrompt(code: string, sourceTypeId: number) {
  return http.delete<AiPromptCatalog>(`/ai/prompts/${code}?sourceTypeId=${sourceTypeId}`)
}
