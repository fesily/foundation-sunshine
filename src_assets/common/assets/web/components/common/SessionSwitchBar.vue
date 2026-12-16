<template>
  <div class="session-switch" v-if="sessionStatus">
    <div class="session-switch__text">
      <b>{{ isZh ? '运行会话' : 'Session' }}: {{ sessionModeLabel }}</b>
      <span v-if="sessionStatus.available">
        {{ isZh ? '核心会话' : 'Core session' }} {{ sessionStatus.core_session_id }}
        · {{ isZh ? '子会话' : 'Child session' }} {{ sessionStatus.bridge?.child_session_id ?? '-' }}
      </span>
      <span v-else class="session-switch__warn">{{ isZh ? '会话桥未运行，请先在主会话启动 sunshine-session-bridge.exe' : 'Session bridge is not running; start sunshine-session-bridge.exe in the console session' }}</span>
    </div>
    <MButton variant="tonal" icon="swap_horiz" :disabled="sessionSwitching || !sessionStatus.available" @click="toggleSessionMode">
      {{ sessionSwitching ? (isZh ? '切换中…' : 'Switching…') : switchSessionLabel }}
    </MButton>
  </div>
</template>

<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { MButton } from 'foundation-ui/vue'
import { apiJson, apiPostJson } from '../../utils/apiFetch.js'

const { t, locale } = useI18n()
const isZh = computed(() => String(locale.value || '').toLowerCase().startsWith('zh'))
const sessionStatus = ref(null)
const sessionSwitching = ref(false)
const sessionModeLabel = computed(() => {
  const m = sessionStatus.value?.mode
  if (m === 'child') return isZh.value ? '子会话（隔离桌面）' : 'Child session (isolated desktop)'
  if (m === 'parent') return isZh.value ? '主会话' : 'Main session'
  return isZh.value ? '未知' : 'Unknown'
})
const switchSessionLabel = computed(() => sessionStatus.value?.mode === 'child' ? (isZh.value ? '切回主会话' : 'Switch to main session') : (isZh.value ? '切换到子会话' : 'Switch to child session'))

async function fetchSessionStatus() {
  try {
    sessionStatus.value = await apiJson('/api/session/status')
  } catch (e) {
    if (sessionStatus.value) sessionStatus.value = { ...sessionStatus.value, available: false, error: e?.message || 'core unavailable' }
  }
}
async function toggleSessionMode() {
  if (sessionSwitching.value) return
  const target = sessionStatus.value?.mode === 'child' ? 'parent' : 'child'
  sessionSwitching.value = true
  try {
    await apiPostJson('/api/session/switch', { mode: target })
    window.dispatchEvent(new CustomEvent('foundation-snackbar', { detail: { message: isZh.value ? '正在切换会话，核心会短暂重启…' : 'Switching session; the core will restart briefly…' } }))
    setTimeout(() => { sessionSwitching.value = false; void fetchSessionStatus() }, 4000)
  } catch (e) {
    sessionSwitching.value = false
    window.dispatchEvent(new CustomEvent('foundation-snackbar', { detail: { message: e?.message || (isZh.value ? '切换失败' : 'Switch failed') } }))
  }
}

let timer = 0
onMounted(() => {
  void fetchSessionStatus()
  timer = setInterval(() => { if (!document.hidden) void fetchSessionStatus() }, 3000)
})
onBeforeUnmount(() => clearInterval(timer))
</script>

<style scoped>
.session-switch { display: flex; align-items: center; justify-content: space-between; gap: 16px; margin: 0 0 12px; padding: 12px 16px; border: 1px solid var(--border, #3a3a3a); border-radius: 10px; background: var(--surface, rgba(255,255,255,0.04)); }
.session-switch__text { display: flex; flex-direction: column; gap: 4px; font-size: 14px; }
.session-switch__warn { color: var(--warning, #e0a040); }
</style>
