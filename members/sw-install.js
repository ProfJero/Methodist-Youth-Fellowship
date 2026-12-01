// PWA Install Prompt Handler
let deferredPrompt;
let installButton = null;

// Create floating install button
function createInstallButton() {
    const button = document.createElement('div');
    button.className = 'install-prompt';
    button.innerHTML = `
        <div class="install-prompt-content">
            <i class="fas fa-download"></i>
            <span>Install App</span>
            <i class="fas fa-times close-install"></i>
        </div>
    `;
    button.style.cssText = `
        position: fixed;
        bottom: 20px;
        left: 20px;
        right: 20px;
        background: #1a1a2e;
        color: white;
        border-radius: 50px;
        padding: 12px 20px;
        display: flex;
        justify-content: space-between;
        align-items: center;
        z-index: 1000;
        box-shadow: 0 4px 12px rgba(0,0,0,0.15);
        cursor: pointer;
        transform: translateY(100px);
        transition: transform 0.3s ease;
        font-family: 'Inter', sans-serif;
    `;
    
    button.querySelector('.install-prompt-content').style.cssText = `
        display: flex;
        align-items: center;
        gap: 12px;
        width: 100%;
        justify-content: space-between;
    `;
    
    button.querySelector('.close-install').style.cssText = `
        cursor: pointer;
        padding: 5px;
    `;
    
    document.body.appendChild(button);
    
    button.addEventListener('click', (e) => {
        if (e.target.classList.contains('close-install')) {
            button.style.transform = 'translateY(100px)';
            setTimeout(() => button.remove(), 300);
            localStorage.setItem('installPromptDismissed', 'true');
            return;
        }
        
        if (deferredPrompt) {
            deferredPrompt.prompt();
            deferredPrompt.userChoice.then((choiceResult) => {
                if (choiceResult.outcome === 'accepted') {
                    console.log('User accepted the install prompt');
                }
                deferredPrompt = null;
                button.remove();
            });
        }
    });
    
    setTimeout(() => {
        button.style.transform = 'translateY(0)';
    }, 100);
    
    return button;
}

// Listen for beforeinstallprompt event
window.addEventListener('beforeinstallprompt', (e) => {
    e.preventDefault();
    deferredPrompt = e;
    
    // Check if user has dismissed before
    const dismissed = localStorage.getItem('installPromptDismissed');
    const installed = localStorage.getItem('appInstalled');
    
    if (!dismissed && !installed) {
        setTimeout(() => {
            createInstallButton();
        }, 2000);
    }
});

// Check if app is installed
window.addEventListener('appinstalled', () => {
    localStorage.setItem('appInstalled', 'true');
    deferredPrompt = null;
    console.log('PWA was installed');
});