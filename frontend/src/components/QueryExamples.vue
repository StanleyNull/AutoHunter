<script setup>
// 语法示例：点一下直接把示例填进查询框，省得手打。
// 示例里的域名占位换成用户自己填的（默认 school.edu.cn）。
const props = defineProps({
  samples: { type: Array, default: () => [] },
});
const emit = defineEmits(["pick"]);
</script>

<template>
  <div class="query-examples">
    <span class="qe-title">套用示例</span>
    <button
      v-for="s in props.samples"
      :key="s"
      type="button"
      class="qe-chip"
      :title="'点击填入：' + s"
      @click="emit('pick', s)"
    ><code>{{ s }}</code></button>
  </div>
</template>
