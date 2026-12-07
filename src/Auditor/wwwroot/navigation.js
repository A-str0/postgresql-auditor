const header = document.querySelector('.site-header');
const row = header.querySelector('.header-inner');
const menu = header.querySelector('.site-menu');

if (typeof menu.showPopover === 'function') {
    let width = 0;
    function fitNavigation() {
        const nextWidth = row.clientWidth;
        if (!header.classList.contains('is-wide') && nextWidth <= width) return;
        width = nextWidth;

        const wasOpen = menu.matches(':popover-open');
        menu.removeAttribute('popover');
        header.classList.add('is-wide');
        if (row.scrollWidth > row.clientWidth) {
            header.classList.remove('is-wide');
            menu.setAttribute('popover', 'auto');
            if (wasOpen) menu.showPopover();
        }
    }
    fitNavigation();
    const observer = new ResizeObserver(fitNavigation);
    observer.observe(row);
    observer.observe(menu);
}
