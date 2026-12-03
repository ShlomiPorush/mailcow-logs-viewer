async function exportCSV(type) {
    try {
        const filters = type === 'messages' && typeof messagesRangeFilters === 'function'
            ? messagesRangeFilters(currentFilters.messages || {}) : currentFilters[type] || {};
        const params = new URLSearchParams();
        for (const [key, value] of Object.entries(filters)) {
            if (value == null || (typeof value === 'string' && !value.trim())) continue;
            params.set(key, value);
        }
        if (type === 'messages' && typeof messagesOrder !== 'undefined' && messagesOrder === 'asc') params.set('order', 'asc');

        const response = await authenticatedFetch(`/api/export/${type}/csv?${params}`, { method: 'HEAD' });
        if (!response.ok) {
            const message = response.status === 404
                ? i18n.t("No data to export. Try different filters.")
                : response.status === 422
                    ? i18n.t("Could not export CSV. Check the filters and try again.")
                    : i18n.t("Could not export CSV. Please try again.");
            throw new Error(message);
        }
        if (response.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== 'text/csv') {
            throw new Error(i18n.t("Could not export CSV. Refresh the page and try again."));
        }
        const link = document.createElement('a');
        link.href = `/api/export/${type}/csv?${params}`;
        link.download = '';
        document.body.appendChild(link);
        link.click();
        link.remove();
        showToast(i18n.t("Download started."), 'success');
    } catch (error) {
        console.error('Failed to export CSV:', error);
        showToast(uiErrorText(error), 'error');
    }
}
