# Xen64 Team

Open `index.html` and choose **Explore with sample data** to try the site without setup. Changes stay in the current tab and disappear on reload. There is no build step.

## Connect your team

1. Create a **new, empty Supabase project** for this team. In **SQL Editor**, paste the entire contents of `supabase-setup.sql` and run it. You can run it again without clearing team data.
2. Open [Authentication → Sign In / Providers](https://supabase.com/dashboard/project/_/auth/providers). Enable email and password signups. Turn off **Confirm email** and save. Set the [minimum password length](https://supabase.com/docs/guides/auth/password-security) to at least 8. Leave anonymous sign-ins off.
3. Copy the project URL and [publishable key](https://supabase.com/docs/guides/api/api-keys) from Supabase. Paste them between the quotes for `SUPABASE_URL` and `SUPABASE_KEY` at the top of `index.html`. A legacy anon key also works. Never put a secret or service_role key in this file or in Git.
4. Check `TEAM_NAME` and `LOGIN_DOMAIN`. Keep the domain unchanged once users join. Enter usernames like `tamil.g`, without an email address. For optional branding, put your own `logo.png` beside `index.html`. Hosted pages use it for the sign-in page, sidebar and favicon. A direct file preview shows the company name.
5. **Create your own account first, before publishing.** From this folder run `python -m http.server 8000 --bind 127.0.0.1`. Open [the local website](http://127.0.0.1:8000/), choose **Create account** and check that your role is Admin. Stop the server with Ctrl+C. The first signup automatically receives admin access.
6. Push **this folder only** to a new empty GitHub repository. From PowerShell inside this folder, run the following. Use the URL of your own new repository when prompted.

```powershell
git add index.html README.md supabase-setup.sql
if (Test-Path logo.png) { git add logo.png }
git commit -m "Connect Xen64 Team"
git remote add origin (Read-Host "New GitHub repository URL")
git push -u origin main
```

7. In GitHub **Settings → Pages** choose **Deploy from a branch**, **main**, **/(root)** and save. Alternatively import the repository into Vercel as a static site with no build command.
8. Open the deployed site and sign in. Share its link with your team. Approve each new account in **Team**. All approved users see every project and payment. Only admins manage payment amounts, project deletion and access.

## Project types and opening payments

Choose a suggested project type or enter your own. Admins can enter the total received so far in **Paid amount** when creating or editing a project. Increasing it from ₹3,000 to ₹5,000 records a new ₹2,000 payment dated today. Keeping it unchanged adds no payment. To reduce the total received, correct the original entry under **Payments**. The pending amount updates automatically.

For an existing database, run the block marked **Project types and initial payments** through **End project types and initial payments** in `supabase-setup.sql` in the Supabase SQL Editor. It adds a dedicated type column and saves a new project and its initial payment in one transaction.

Until then, the app stores the type on a tagged first line of the description and saves the payment separately. The SQL block moves existing tags into the type column. If a payment cannot be confirmed, refresh the project's **Payments** tab and verify the history before recording it again.

## If signup stops at “Signup needs attention”

Usernames become internal addresses such as `tamil.g@team.xen64tech.site`. They have no inbox. If Supabase asks for verification or reports an invalid email address, check **Confirm email** in step 2 on the project configured in `index.html`. Choose **Check again** after saving. Keep the Email provider enabled and leave `LOGIN_DOMAIN` unchanged. If a previous attempt already created a user, check its confirmation status under **Authentication → Users** before retrying.

This setup skips email verification for the entire Supabase project. Use a dedicated project, register the owner first, and verify each team member before approving access.

## Before using client data

Test with a second browser and a member account. Check approvals, live chat, file upload and download, and password reset. The reset function updates Supabase Auth and revokes sessions. It relies on the Auth database schema, so check it again after Auth upgrades. Use the app to delete projects so it can remove private files through the [Storage API](https://supabase.com/docs/guides/storage/schema/design). Download links expire after 60 seconds.
