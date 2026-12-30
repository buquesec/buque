<template>
  <el-form-item label="格式" required>
    <el-checkbox-group :model-value="modelValue" @change="onChange">
      <el-checkbox value="xlsx">Excel</el-checkbox>
      <el-checkbox value="docx">Word</el-checkbox>
      <el-checkbox value="pdf">PDF</el-checkbox>
      <el-checkbox value="md">Markdown</el-checkbox>
    </el-checkbox-group>
    <p class="fmt-hint">可多选。选一种时直接下载该文件，选多种时打成一个压缩包。</p>
  </el-form-item>
</template>

<script setup lang="ts">
defineProps<{ modelValue: string[] }>()
const emit = defineEmits<{ 'update:modelValue': [string[]] }>()

function onChange(value: Array<string | number | boolean>) {
  const selected = value.map(String)
  const order = ['xlsx', 'docx', 'pdf', 'md']
  emit(
    'update:modelValue',
    order.filter((item) => selected.includes(item)),
  )
}
</script>

<style scoped>
.fmt-hint {
  margin: 6px 0 0;
  color: var(--el-text-color-secondary);
  font-size: 12px;
  line-height: 1.5;
}
</style>
