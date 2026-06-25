document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('.js-confirm').forEach((form) => {
    form.addEventListener('submit', (event) => {
      const message = form.dataset.confirm || 'Подтвердить действие?';
      if (!window.confirm(message)) {
        event.preventDefault();
      }
    });
  });
});
