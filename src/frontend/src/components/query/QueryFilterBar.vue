<template>
  <div class="qfb">
    <div class="qfb-main">
      <el-input
        :model-value="keyword"
        clearable
        :placeholder="keywordPlaceholder"
        class="qfb-keyword"
        @update:model-value="emit('update:keyword', String($event ?? ''))"
        @keyup.enter="emit('search')"
      />
      <button
        v-for="(cond, index) in conditions"
        v-show="expandedId !== cond.id"
        :key="cond.id || index"
        type="button"
        class="qfb-chip"
        @click="expand(cond.id)"
      >
        <span>{{ chipText(cond) }}</span>
        <el-icon class="qfb-chip-x" @click.stop="removeAt(index)"><Close /></el-icon>
      </button>
      <el-popover v-model:visible="pickerOpen" placement="bottom-start" :width="320" trigger="click">
        <template #reference>
          <el-button :disabled="!fields.length">筛选</el-button>
        </template>
        <el-input v-model="pickerKeyword" clearable placeholder="请输入搜索的内容" />
        <div class="qfb-picker">
          <div v-for="field in filteredFields" :key="field.key" class="qfb-picker-row" @click="toggleField(field.key, !hasField(field.key))">
            <el-checkbox :model-value="hasField(field.key)" />
            <span class="qfb-picker-name">{{ field.label }}</span>
            <span class="qfb-picker-type">{{ typeLabel(field.type) }}</span>
          </div>
          <p v-if="!filteredFields.length" class="qfb-picker-empty">没有匹配的字段</p>
        </div>
      </el-popover>
      <el-button type="primary" @click="onSearch">查询</el-button>
      <el-button @click="onReset">重置</el-button>
    </div>
    <div v-if="expanded" ref="editorRef" class="qfb-row">
      <span class="qfb-label">{{ labelOf(expanded.field) }}</span>
      <el-select :model-value="expanded.op" class="qfb-op" @update:model-value="setOp(expandedIndex, String($event))">
        <el-option v-for="op in opsOf(expanded.field)" :key="op.value" :label="op.label" :value="op.value" />
      </el-select>
      <el-select
        v-if="typeOf(expanded.field) === 'enum'"
        :model-value="asList(expanded.value)"
        multiple
        collapse-tags
        collapse-tags-tooltip
        filterable
        clearable
        placeholder="请选择"
        class="qfb-value"
        @update:model-value="setValue(expandedIndex, $event)"
      >
        <el-option v-for="opt in optionsOf(expanded.field)" :key="opt.value" :label="opt.label" :value="opt.value" />
      </el-select>
      <el-date-picker
        v-else-if="typeOf(expanded.field) === 'time'"
        :model-value="asText(expanded.value)"
        type="date"
        value-format="YYYY-MM-DD"
        placeholder="选择日期"
        class="qfb-value"
        @update:model-value="setValue(expandedIndex, $event || '')"
      />
      <el-input
        v-else
        :model-value="asText(expanded.value)"
        clearable
        placeholder="请输入"
        class="qfb-value"
        @update:model-value="setValue(expandedIndex, String($event ?? ''))"
        @keyup.enter="commitExpanded(true)"
      />
      <el-button link type="danger" @click="removeAt(expandedIndex)">移除</el-button>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { Close } from '@element-plus/icons-vue'

export type FilterValue = string | string[]

export interface FilterOption {
  label: string
  value: string
}

export interface FilterField {
  key: string
  label: string
  type: 'string' | 'enum' | 'time'
  options?: FilterOption[]
}

export interface FilterCondition {
  id?: string
  field: string
  op: string
  value: FilterValue
}

const props = defineProps<{
  keyword: string
  conditions: FilterCondition[]
  fields: FilterField[]
  keywordPlaceholder?: string
}>()

const emit = defineEmits<{
  'update:keyword': [string]
  'update:conditions': [FilterCondition[]]
  search: []
  reset: []
}>()

const OPS = {
  string: [
    { value: 'contains', label: '包含' },
    { value: 'not_contains', label: '不包含' },
  ],
  enum: [
    { value: 'in', label: '属于' },
    { value: 'not_in', label: '不属于' },
  ],
  time: [
    { value: 'gt', label: '大于' },
    { value: 'lt', label: '小于' },
  ],
}

const pickerOpen = ref(false)
const pickerKeyword = ref('')
const expandedId = ref<string | null>(null)
const editorRef = ref<HTMLElement | null>(null)

const filteredFields = computed(() => {
  const kw = pickerKeyword.value.trim()
  if (!kw) return props.fields
  return props.fields.filter((field) => field.label.includes(kw))
})

const expandedIndex = computed(() => props.conditions.findIndex((cond) => cond.id === expandedId.value))
const expanded = computed(() => (expandedIndex.value >= 0 ? props.conditions[expandedIndex.value] : null))

function fieldOf(key: string) {
  return props.fields.find((field) => field.key === key)
}

function typeOf(key: string) {
  return fieldOf(key)?.type || 'string'
}

function labelOf(key: string) {
  return fieldOf(key)?.label || key
}

function optionsOf(key: string) {
  return fieldOf(key)?.options || []
}

function opsOf(key: string) {
  return OPS[typeOf(key)]
}

function typeLabel(type: FilterField['type']) {
  if (type === 'enum') return '下拉选项'
  if (type === 'time') return '日期'
  return '文本'
}

function asList(value: FilterValue) {
  return Array.isArray(value) ? value : value ? [value] : []
}

function asText(value: FilterValue) {
  return Array.isArray(value) ? value[0] || '' : value || ''
}

function filled(cond: FilterCondition) {
  if (Array.isArray(cond.value)) return cond.value.length > 0
  return cond.value.trim() !== ''
}

function opLabel(cond: FilterCondition) {
  return opsOf(cond.field).find((op) => op.value === cond.op)?.label || cond.op
}

function valueLabel(cond: FilterCondition) {
  if (!filled(cond)) return '未填写'
  if (typeOf(cond.field) === 'enum') {
    const selected = asList(cond.value)
    const labels = selected.map((value) => optionsOf(cond.field).find((opt) => opt.value === value)?.label || value)
    return labels.join('、')
  }
  return asText(cond.value)
}

function chipText(cond: FilterCondition) {
  return `${labelOf(cond.field)} ${opLabel(cond)} ${valueLabel(cond)}`
}

function hasField(key: string) {
  return props.conditions.some((cond) => cond.field === key)
}

function expand(id?: string) {
  expandedId.value = id || null
}

function collapseIfFilled(index: number) {
  const cond = props.conditions[index]
  if (cond && filled(cond)) expandedId.value = null
}

function addField(key: string) {
  const field = fieldOf(key)
  if (!field) return
  const existing = props.conditions.find((cond) => cond.field === key)
  if (existing) {
    expand(existing.id)
    pickerOpen.value = false
    return
  }
  const id = crypto.randomUUID()
  const op = OPS[field.type][0].value
  const value: FilterValue = field.type === 'enum' ? [] : ''
  emit('update:conditions', [...props.conditions, { id, field: key, op, value }])
  expandedId.value = id
  pickerOpen.value = false
}

function toggleField(key: string, checked: boolean) {
  if (checked) {
    addField(key)
    return
  }
  if (expandedId.value && props.conditions.some((cond) => cond.id === expandedId.value && cond.field === key)) {
    expandedId.value = null
  }
  emit('update:conditions', props.conditions.filter((cond) => cond.field !== key))
}

function setOp(index: number, op: string) {
  const next = props.conditions.map((cond, i) => (i === index ? { ...cond, op } : cond))
  emit('update:conditions', next)
}

function onPointerDown(event: PointerEvent) {
  if (expandedIndex.value < 0) return
  const target = event.target
  if (target instanceof Node && editorRef.value?.contains(target)) return
  if (target instanceof Element && target.closest('.el-popper, .el-picker__popper')) return
  collapseIfFilled(expandedIndex.value)
}

onMounted(() => document.addEventListener('pointerdown', onPointerDown, true))
onBeforeUnmount(() => document.removeEventListener('pointerdown', onPointerDown, true))

function setValue(index: number, value: FilterValue) {
  const next = props.conditions.map((cond, i) => (i === index ? { ...cond, value } : cond))
  emit('update:conditions', next)
}

function commitExpanded(search: boolean) {
  collapseIfFilled(expandedIndex.value)
  if (search) emit('search')
}

function removeAt(index: number) {
  const removed = props.conditions[index]
  if (removed?.id === expandedId.value) expandedId.value = null
  emit('update:conditions', props.conditions.filter((_, i) => i !== index))
}

function onSearch() {
  collapseIfFilled(expandedIndex.value)
  emit('search')
}

function onReset() {
  expandedId.value = null
  pickerKeyword.value = ''
  emit('reset')
}
</script>

<style scoped>
.qfb-main,
.qfb-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.qfb-main {
  width: 100%;
}
.qfb-row {
  margin-top: 10px;
}
.qfb-keyword {
  flex: 1;
  width: auto;
  min-width: 240px;
}
.qfb-chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  max-width: 280px;
  height: 32px;
  padding: 0 8px;
  border: 1px solid var(--el-border-color);
  border-radius: 4px;
  background: var(--el-fill-color-light);
  color: var(--el-text-color-regular);
  cursor: pointer;
}
.qfb-chip span {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.qfb-chip-x {
  flex: none;
  color: var(--el-text-color-secondary);
}
.qfb-label {
  width: 88px;
  flex: none;
  color: var(--el-text-color-regular);
}
.qfb-op {
  width: 110px;
  flex: none;
}
.qfb-value {
  width: 320px;
  max-width: 100%;
}
.qfb-picker {
  max-height: 280px;
  margin-top: 8px;
  overflow: auto;
}
.qfb-picker-row {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 6px 2px;
  cursor: pointer;
}
.qfb-picker-name {
  flex: 1;
}
.qfb-picker-type {
  color: var(--el-text-color-secondary);
  font-size: 12px;
}
.qfb-picker-empty {
  margin: 8px 0;
  color: var(--el-text-color-secondary);
  text-align: center;
}
</style>
