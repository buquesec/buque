<script setup lang="ts">
import type { Component } from 'vue'

withDefaults(
  defineProps<{
    tip: string
    icon: Component
    type?: 'primary' | 'success' | 'warning' | 'danger' | 'info'
    disabled?: boolean
    loading?: boolean
  }>(),
  { type: 'primary', disabled: false, loading: false },
)

const emit = defineEmits<{ click: [] }>()
</script>

<template>
  <el-tooltip :content="tip" placement="top" :show-after="300">
    <span class="op-slot">
      <el-button link :type="type" :disabled="disabled" :loading="loading" @click="emit('click')">
        <el-icon><component :is="icon" /></el-icon>
      </el-button>
    </span>
  </el-tooltip>
</template>

<style scoped>
.op-slot {
  display: inline-flex;
  width: 28px;
  justify-content: center;
}
.op-slot :deep(.el-button) {
  padding: 0;
  height: 22px;
  width: 22px;
}
</style>
