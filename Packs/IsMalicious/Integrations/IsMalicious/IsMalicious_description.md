## IsMalicious

### Get API credentials

1. Sign in to [your IsMalicious account](https://ismalicious.com/app/account), or create an account first.
2. Generate an API key and API secret in the account settings. The account page also shows the **X-API-KEY value**, the Base64 of `apiKey:apiSecret`.
3. Either paste the X-API-KEY value in the **X-API-KEY value, or the API secret** password field and leave the **API key** username empty, or put the API key in the username and the API secret in the password: the integration then builds the X-API-KEY value itself.
4. An API key without its secret is refused before any request, with an explicit error. Keep the secret and the X-API-KEY value secret.

### Configure the integration instance

API checks require REST access and consume the account's applicable request quota. TAXII feed access is separate. Enable **Use system proxy settings** only if requests should use the proxy configured in Cortex. TLS verification is mandatory; redirects and automatic retries are disabled.

Select **Source Reliability** using your team's assessment of the provider, independently of indicator risk and confidence. The default is F (cannot be judged).

### Test connection and troubleshoot

**Test** checks `example.com` to validate authentication, not indicator safety. For HTTP 401, the error carries the API's explanation of what is wrong with the credential. For HTTP 403, verify the API permissions. For HTTP 429, check the account's quota and rate limits. An error or an unknown response does not produce a benign verdict.
