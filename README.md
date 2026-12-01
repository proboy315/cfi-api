# ProBoy Login

Heroku ke liye WhatsApp pairing login. Server aur dono pages ka code **sirf `index.js`** mein hai. Generator `/autologin` par milta hai aur website mein **ek hi script tag** lagta hai. Koi wakeup script, fixed channel array, `gifted-btns`, ya exported WhatsApp credentials nahin hain.

## Deploy

1. In files ko Git repository mein rakhein: `index.js`, `package.json`, `package-lock.json`, `app.json`, `Procfile`.
2. Heroku par Node app deploy karein. `app.json` ek web dyno aur `LOGIN_SECRET` configure karta hai.
3. Heroku config var `ALLOWED_ORIGINS` mein apni websites ke origins likhein, misal: `https://example.com,https://www.example.com`. Agar ye khaali ho to sirf app ki apni origin chalegi. `*` kisi bhi website ko embed karne deta hai.
4. App khol kar `/autologin` par jayein, tag generate karein, aur apni website par `</body>` se pehle paste karein.

Local run:

```bash
npm ci
LOGIN_SECRET=replace-with-at-least-32-random-characters npm start
```

Heroku `PORT` khud deta hai. Local default port `3000` hai.

CLI se deploy karte waqt `app.json` ke env values khud set karein:

```bash
heroku create APP_NAME --stack heroku-24
heroku config:set LOGIN_SECRET="$(openssl rand -hex 32)" ALLOWED_ORIGINS="https://your-website.com" NODE_ENV=production --app APP_NAME
git push heroku main
```

## Login flow

- Script load hote hi server ke `/autologin/api/channels` endpoint se fresh channel list fetch hoti hai. Server ka default source `https://proboy.vercel.app/bot/ids.json` hai; list code mein hardcode nahin hai.
- Generator ke textarea mein jitni extra channel links, invite codes, ya newsletter JIDs chahiye, ek per line daal sakte hain. Request body ki practical limit 256 KB hai.
- Visitor apna WhatsApp number enter karta hai, temporary device linking approve karta hai, aur **alag checkbox** se remote aur extra channels follow karne ka choice deta hai. Checkbox unchecked ho to koi channel follow nahin hota.
- Pairing ke baad bot sirf **ek message** bhejta hai: 10 character login key. Key one time hai aur ek ghante mein expire hoti hai.
- Server linked device removal ka request bhejta hai, mumkin ho to WhatsApp acknowledgement ka wait karta hai, aur local auth files delete karta hai. Network failure ya process crash mein remote removal guarantee nahin ho sakti; visitor ko WhatsApp **Linked Devices** mein confirm karna chahiye.
- Key verify hone par 30 din ka signed website token milta hai. WhatsApp auth credentials kabhi browser ko nahin diye jate.

`ids.json` abhi 11 entries deta hai, jinka `id` `@newsletter` JID hai. App un JIDs ko direct follow karne ki koshish karta hai **sirf visitor ke opt in ke baad**. Invite code ya full channel URL extra field mein add kiya ja sakta hai.

## Website integration

Generator ek tag deta hai, misal:

```html
<script src="https://YOUR-HEROKU-APP.herokuapp.com/autologin.js"
  data-brand="My Site"
  data-channels="%5B%5D"
  data-redirect="/dashboard"
  defer></script>
```

Successful login par `proboy_login` event fire hota hai:

```js
window.addEventListener('proboy_login', (event) => {
  const { number, token, expiresAt } = event.detail;
  // Is token ko apne backend par verify kar ke apni site ki session banayein.
});
```

**Apni website ke backend par token verify karein.** Browser event ya localStorage value ko akela login proof na samjhein. Backend is endpoint ko call kar sakta hai:

```http
POST https://YOUR-HEROKU-APP.herokuapp.com/autologin/api/session
Content-Type: application/json

{"token":"SIGNED_TOKEN","siteOrigin":"https://your-website.com"}
```

Successful response mein `number`, `verifiedAt`, aur `expiresAt` milte hain. `siteOrigin` wahi origin hona chahiye jahan se visitor login hua.

## Deployment notes

- Ek web dyno rakhein. Pending pairing aur one-time keys memory mein hain; dyno restart se pending flow khatam hoga. Signed website tokens `LOGIN_SECRET` same rehne tak valid rehte hain.
- `ALLOWED_ORIGINS` ko production mein apni domains tak limited rakhna behtar hai. Pairing aur verify endpoints par IP aur phone rate limits hain.
- Baileys unofficial WhatsApp connection use karta hai. WhatsApp protocol badalne par pairing ya channel methods ko update karna par sakta hai.
- User ya server logout request fail hone par **Linked Devices** mein device manually remove karein. Crash ke baad app purani local auth files startup par delete karta hai.
