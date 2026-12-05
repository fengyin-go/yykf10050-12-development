<template>
  <div class="app-shell">
    <aside class="app-side">
      <h1 class="app-title">合同审查台</h1>
      <nav class="nav-list">
        <RouterLink v-for="item in navItems" :key="item.path" :to="item.path" class="nav-item">
          {{ item.label }}
        </RouterLink>
      </nav>
    </aside>
    <main class="app-main">
      <header class="app-head">
        <span class="head-desc">本地NLP模型根据合同条款段落判断风险级别与缺失条款，展示判断依据并将模糊条款交给人工复核。</span>
      </header>
      <RouterView :key="$route.path" />
    </main>
  </div>
</template>

<script setup lang="ts">
const navItems = [{ label: "运营概览", path: "/" }, { label: "受控报告包", path: "/controlled" }, { label: "合同登记", path: "/contract" }, { label: "条款抽取", path: "/clause" }, { label: "风险模型", path: "/risk_model" }, { label: "风险评估", path: "/risk_result" }, { label: "人工复核", path: "/review" }, { label: "条款模板", path: "/template" }, { label: "缺失条款", path: "/gap" }, { label: "签约主体", path: "/party" }, { label: "期限管理", path: "/deadline" }, { label: "修订记录", path: "/amendment" }, { label: "关键词库", path: "/keyword" }, { label: "训练样本", path: "/train_data" }, { label: "版本比对", path: "/compare" }, { label: "法规库", path: "/statute" }, { label: "纠错反馈", path: "/feedback" }, { label: "义务矩阵", path: "/obligation" }, { label: "违约金条款", path: "/penalty" }, { label: "历史合同", path: "/history" }, { label: "批量审核", path: "/batch" }, { label: "审核报告", path: "/report" }]
</script>
