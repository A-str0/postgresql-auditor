const header = document.querySelector('.site-header');
const row = header.querySelector('.header-inner');
const menu = header.querySelector('.site-menu');
const trigger = header.querySelector('.menu-button');

if (typeof menu.showPopover === 'function') {
    let width = 0;
    function fitNavigation() {
        const nextWidth = row.clientWidth;
        if (!header.classList.contains('is-wide') && nextWidth <= width) return;
        width = nextWidth;

        const wasOpen = menu.matches(':popover-open');
        const focused = document.activeElement;
        const focusedLink = menu.contains(focused) ? focused : null;
        menu.removeAttribute('popover');
        header.classList.add('is-wide');
        if (row.scrollWidth > row.clientWidth) {
            header.classList.remove('is-wide');
            menu.setAttribute('popover', 'auto');
            if (wasOpen || focusedLink) menu.showPopover();
            if (focused === trigger) trigger.focus({ preventScroll: true });
        } else if (focused === trigger) {
            (menu.querySelector('[aria-current]') ?? menu.querySelector('a')).focus({ preventScroll: true });
        }
        focusedLink?.focus({ preventScroll: true });
    }
    fitNavigation();
    const observer = new ResizeObserver(fitNavigation);
    observer.observe(row);
    observer.observe(menu);
}
