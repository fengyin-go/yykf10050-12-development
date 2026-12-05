import { createRouter, createWebHistory } from 'vue-router'

import Overview from '@/views/Overview.vue'
import ControlledPackageView from '@/views/ControlledPackageView.vue'
import WorkbenchView from '@/views/WorkbenchView.vue'

const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', name: 'overview', component: Overview },
    { path: '/controlled', name: 'controlled-package', component: ControlledPackageView },
    { path: '/:moduleKey', name: 'module', component: WorkbenchView, props: true },
  ],
})

export default router
