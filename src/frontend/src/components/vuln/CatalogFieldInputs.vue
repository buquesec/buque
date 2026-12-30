<template>
  <template v-if="fields.length">
    <div v-if="title" class="form-section-title">{{ title }}</div>
    <el-form-item
      v-for="f in fields"
      :key="f.fieldKey"
      :label="f.label"
      :required="f.required"
    >
      <el-input-number
        v-if="f.fieldType === 'NUMBER'"
        :model-value="asNumber(modelValue[f.fieldKey])"
        controls-position="right"
        style="width: 100%"
        @update:model-value="set(f.fieldKey, $event)"
      />
      <el-select
        v-else-if="f.fieldType === 'ENUM'"
        :model-value="asText(modelValue[f.fieldKey])"
        clearable
        style="width: 100%"
        @update:model-value="set(f.fieldKey, $event)"
      >
        <el-option v-for="opt in f.options || []" :key="opt" :label="opt" :value="opt" />
      </el-select>
      <el-input
        v-else
        :model-value="asText(modelValue[f.fieldKey])"
        :type="f.fieldType === 'TEXTAREA' ? 'textarea' : 'text'"
        :rows="f.fieldType === 'TEXTAREA' ? 3 : undefined"
        :placeholder="f.description || f.label"
        @update:model-value="set(f.fieldKey, $event)"
      />
    </el-form-item>
  </template>
</template>

<script setup lang="ts">
import type { VulnFieldDef } from '@/api/vuln'

const props = defineProps<{
  fields: VulnFieldDef[]
  modelValue: Record<string, unknown>
  title?: string
}>()

const emit = defineEmits<{
  'update:modelValue': [Record<string, unknown>]
}>()

function set(key: string, val: unknown) {
  emit('update:modelValue', { ...props.modelValue, [key]: val })
}

function asText(v: unknown) {
  if (v == null) return ''
  return String(v)
}

function asNumber(v: unknown) {
  if (v == null || v === '') return undefined
  const n = Number(v)
  return Number.isFinite(n) ? n : undefined
}
</script>

<style scoped>
.form-section-title {
  margin: 4px 0 12px;
  padding-top: 8px;
  border-top: 1px solid var(--el-border-color-lighter);
  font-size: 13px;
  font-weight: 600;
  color: var(--el-text-color-secondary);
}
</style>
