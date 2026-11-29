<script setup>
// TOKEN 用量可视化：输入/输出构成条 + 缓存命中环 + 请求效率
import { computed } from "vue";

const props = defineProps({
  usage: { type: Object, default: () => ({}) },
  readonly: { type: Boolean, default: false },
});

function fmt(n) {
  const v = Number(n || 0);
  if (v >= 1_000_000_000) return `${(v / 1_000_000_000).toFixed(2)}B`;
  if (v >= 1_000_000) return `${(v / 1_000_000).toFixed(2)}M`;
  if (v >= 10_000) return `${Math.round(v / 1000)}K`;
  if (v >= 1000) return `${(v / 1000).toFixed(1)}K`;
  return String(v);
}

const u = computed(() => props.usage || {});
const total = computed(() => Number(u.value.total_tokens || 0));
const prompt = computed(() => Number(u.value.prompt_tokens || 0));
const completion = computed(() => Number(u.value.completion_tokens || 0));
const requests = computed(() => Number(u.value.requests || 0));
const hasData = computed(() => total.value > 0 || requests.value > 0);

// 输入/输出占比（以 total 为分母，若二者之和大于 total 则按二者之和归一）
const ioBase = computed(() => Math.max(total.value, prompt.value + completion.value, 1));
const inPct = computed(() => Math.round((prompt.value / ioBase.value) * 100));
const outPct = computed(() => Math.max(0, 100 - inPct.value));

// 缓存命中率
const cacheHit = computed(() => Number(u.value.cache_hit_tokens || 0));
const cacheMiss = computed(() => Number(u.value.cache_miss_tokens || 0));
const cacheBase = computed(() => cacheHit.value + cacheMiss.value || prompt.value);
const cacheRate = computed(() => {
  if (!cacheBase.value) return null;
  return Math.round((cacheHit.value / cacheBase.value) * 100);
});
// 缓存省下的等效 token：命中部分按 1/10 计价，相当于省掉命中量的 90%
const cacheSaved = computed(() => Math.round(cacheHit.value * 0.9));

// 环形进度几何
const R = 26;
const C = 2 * Math.PI * R;
const dash = computed(() => {
  const pct = cacheRate.value ?? 0;
  return `${(C * pct) / 100} ${C}`;
});

const perRequest = computed(() => {
  if (!requests.value) return 0;
  return Math.round(total.value / requests.value);
});
const outShare = computed(() => {
  const base = prompt.value + completion.value;
  return base ? Math.round((completion.value / base) * 100) : 0;
});
</script>

<template>
  <div v-if="hasData" class="usage-strip">
    <div class="usage-head">
      <span class="usage-title">TOKEN 用量</span>
      <b class="usage-total">{{ fmt(total) }}</b>
    </div>

    <div class="usage-bar-wrap">
      <div class="usage-bar" :title="`输入 ${fmt(prompt)} · 输出 ${fmt(completion)}`">
        <span class="seg in" :style="{ width: inPct + '%' }"></span>
        <span class="seg out" :style="{ width: outPct + '%' }"></span>
      </div>
      <div class="usage-legend">
        <span class="lg in"><i></i>输入 {{ fmt(prompt) }} <em>{{ inPct }}%</em></span>
        <span class="lg out"><i></i>输出 {{ fmt(completion) }} <em>{{ outPct }}%</em></span>
      </div>
    </div>

    <div class="usage-cache">
      <svg viewBox="0 0 64 64" class="cache-ring" role="img" :aria-label="'缓存命中率 ' + (cacheRate ?? 0) + '%'">
        <circle class="ring-bg" cx="32" cy="32" :r="R" />
        <circle class="ring-fg" cx="32" cy="32" :r="R"
          :stroke-dasharray="dash" stroke-dashoffset="0" />
      </svg>
      <div class="cache-meta">
        <b>{{ cacheRate === null ? "—" : cacheRate + "%" }}</b>
        <span>缓存命中</span>
        <small v-if="cacheSaved > 0">≈ 省下 {{ fmt(cacheSaved) }}</small>
      </div>
    </div>

    <div class="usage-stats">
      <div><b>{{ requests }}</b><span>请求</span></div>
      <div><b>{{ fmt(perRequest) }}</b><span>均耗 / 次</span></div>
      <div><b>{{ outShare }}%</b><span>输出占比</span></div>
    </div>
  </div>
</template>
