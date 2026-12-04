(function (w) {
  function initHostFilters(ctx) {
    const api = ctx || {};

    const vulnModule = w.phase3HostFiltersVuln;
    const uiModule = w.phase3HostFiltersUi;

    if (!uiModule || typeof uiModule.initHostFiltersUi !== 'function') {
      throw new Error('phase3HostFiltersUi.initHostFiltersUi is required');
    }
    if (!vulnModule || typeof vulnModule.initHostFiltersVuln !== 'function') {
      throw new Error('phase3HostFiltersVuln.initHostFiltersVuln is required');
    }

    let clearVulnerability = function () { };

    const uiOut = uiModule.initHostFiltersUi({
      getState: api.getState,
      setState: api.setState,
      syncSelectionState: api.syncSelectionState,
      applyHostFilters: api.applyHostFilters,
      clearVulnerability: (render) => clearVulnerability(render),
      reloadHosts: api.reloadHosts,
      getCurrentPermissions: api.getCurrentPermissions,
    }) || {};

    const vulnOut = vulnModule.initHostFiltersVuln({
      getState: api.getState,
      setState: api.setState,
      syncSelectionState: api.syncSelectionState,
      applyHostFilters: api.applyHostFilters,
      pollJob: api.pollJob,
      escapeHtml: api.escapeHtml,
      matchesGlob: api.matchesGlob,
      setVulnOpen: uiOut.setVulnOpen,
      getLiveTargets: api.getLiveTargets,
      getCurrentPermissions: api.getCurrentPermissions,
      reviewHostTargets: api.reviewHostTargets,
    }) || {};

    if (typeof vulnOut.clearVulnFilter === 'function') clearVulnerability = vulnOut.clearVulnFilter;
    return {
      updateUpgradeControls: vulnOut.updateUpgradeControls,
      renderFilterChips: uiOut.renderFilterChips,
    };
  }

  w.phase3HostFilters = {
    initHostFilters: initHostFilters,
  };
})(window);
