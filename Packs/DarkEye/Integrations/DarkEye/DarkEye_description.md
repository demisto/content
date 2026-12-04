## DarkEye

DarkEye searches for a domain in two products, each with its own API key:

- HaveIBeenRansom: ransomware leaks and data breaches.
- Breach House: ransomware, breach, lead and stealer listings.

### Configuration

Both keys are optional, but at least one is required. A product without a key is skipped.

### Credentials

**HaveIBeenRansom API token**

1. Log in to your HaveIBeenRansom account. Every plan comes with a personal API token.
2. Open your profile and copy the API token.
3. Paste it into **HaveIBeenRansom API Key**.

For details, see the [HaveIBeenRansom API documentation](https://haveibeenransom.com/howapi).

**Breach House API token**

1. Log in to your Breach House account.
2. Copy the API token from your account. You can also request one with `POST /api/v1/auth/token`.
3. Paste it into **Breach House API Key**.

For details, see the [Breach House API documentation](https://breach.house/docs).

### Limitations

**Note:** For HaveIBeenRansom, **Test** runs a domain search that counts against your daily API quota, because HaveIBeenRansom has no account endpoint. For Breach House, **Test** calls the account endpoint.
