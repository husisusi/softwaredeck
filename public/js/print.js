/* Softwaredeck print page: button opens the browser print dialog ("Save as PDF"). */
(function () {
   'use strict';
   var btn = document.getElementById('sd-print-btn');
   if (btn) {
      btn.addEventListener('click', function () { window.print(); });
   }
   window.addEventListener('load', function () {
      setTimeout(function () { window.print(); }, 300);
   });
})();
