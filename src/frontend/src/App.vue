<template>
  <router-view />
</template>

<script setup lang="ts">
import { useSessionWatchdog } from '@/composables/useSessionWatchdog'

useSessionWatchdog()
</script>
