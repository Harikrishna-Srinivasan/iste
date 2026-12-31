/* Firebase Cloud Messaging service worker for the web portal.
 * Served from the repo root by both Flask apps (static_url_path="").
 * Required by dashboard.html and by firebase.messaging().getToken().
 */
importScripts('https://www.gstatic.com/firebasejs/10.12.0/firebase-app-compat.js');
importScripts('https://www.gstatic.com/firebasejs/10.12.0/firebase-messaging-compat.js');

// Public web config (same values as /student/firebase-config).
firebase.initializeApp({
    apiKey: 'AIzaSyD8oq-ROjFuhIDvoWJ_tCR17YDmi3ga3xc',
    authDomain: 'iste-888e2.firebaseapp.com',
    projectId: 'iste-888e2',
    storageBucket: 'iste-888e2.firebasestorage.app',
    messagingSenderId: '44434788534',
    appId: '1:44434788534:android:b31f9a87ebbc37057ad617'
});

const messaging = firebase.messaging();

messaging.onBackgroundMessage((payload) => {
    const title = (payload.notification && payload.notification.title) || 'ISTE Notification';
    const options = {
        body: (payload.notification && payload.notification.body) || '',
        icon: '/iste.png',
        data: payload.data || {}
    };
    self.registration.showNotification(title, options);
});

self.addEventListener('notificationclick', (event) => {
    event.notification.close();
    event.waitUntil(
        self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clients) => {
            for (const client of clients) {
                if ('focus' in client) return client.focus();
            }
            return self.clients.openWindow('/dashboard');
        })
    );
});
