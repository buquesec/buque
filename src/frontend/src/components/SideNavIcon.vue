<script setup lang="ts">
import { computed, type Component } from 'vue'
import {
  Bell,
  CircleCheck,
  Clock,
  Collection,
  Connection,
  CopyDocument,
  Cpu,
  DataAnalysis,
  Document,
  Finished,
  Flag,
  Folder,
  FolderOpened,
  Grid,
  Key,
  List,
  UserFilled,
  Lock,
  Menu,
  Monitor,
  Notebook,
  OfficeBuilding,
  PriceTag,
  Search,
  Setting,
  SetUp,
  Share,
  Stamp,
  Tickets,
  Upload,
  User,
} from '@element-plus/icons-vue'

const props = defineProps<{
  path: string
  title: string
}>()

/** 按路径取图标。没配到时用菜单名第一个字，该项仍可点。 */
const ICONS: Record<string, Component> = {
  '/workbench/posture': DataAnalysis,
  '/work-orders/todos': Finished,
  '/work-orders/timing': Clock,
  '/notifications': Bell,
  '/vulnerabilities': List,
  '/vulnerabilities/baseline': Collection,
  '/vulnerabilities/whitelist': CircleCheck,
  '/vulnerabilities/regulatory': Stamp,
  '/vulnerabilities/campaigns': Flag,
  '/vulnerabilities/risk': Search,
  '/discovery/tasks': Tickets,
  '/discovery/compare': CopyDocument,
  '/discovery/gate': Lock,
  '/vulnerabilities/reports': Document,
  '/assets/projects': Folder,
  '/assets/app-systems': Grid,
  '/assets/app-subsystems': Menu,
  '/assets/repos': FolderOpened,
  '/system/org': OfficeBuilding,
  '/system/users': User,
  '/system/roles': UserFilled,
  '/system/account': Lock,
  '/system/config': Setting,
  '/system/ai-config': Cpu,
  '/system/vuln-config': SetUp,
  '/system/field-catalog': Notebook,
  '/system/vuln-tags': PriceTag,
  '/system/update': Upload,
  '/system/password-policy': Key,
  '/system/notifications': Bell,
  '/discovery/tools': Monitor,
  '/discovery/cleansing': Connection,
  '/system/workflows': Share,
  '/system/logs': Document,
  '/system/ops-logs': Notebook,
}

const icon = computed(() => ICONS[props.path])
</script>

<template>
  <el-icon v-if="icon" class="side-nav-icon"><component :is="icon" /></el-icon>
  <span v-else class="side-nav-fallback" aria-hidden="true">{{ title.slice(0, 1) }}</span>
</template>

<style scoped>
.side-nav-icon {
  width: 18px;
  height: 18px;
  font-size: 18px;
}
.side-nav-fallback {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 18px;
  height: 18px;
  font-size: 12px;
  font-weight: 600;
  line-height: 1;
}
</style>
