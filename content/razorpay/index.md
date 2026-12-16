+++
title = "razorpay"
date = 2026-12-16
_build = { list = "never" }
+++


- There is no such thing as a “trial”. You just create a mandate for an actual subscription, and just set the [`start_at`](https://razorpay.com/docs/api/payments/subscriptions/create-subscription) to a date in the future.
- [`cancel_at_cycle_end`](https://razorpay.com/docs/api/payments/subscriptions/cancel-subscription) can only be used on an active billing cycle. Which leaves you with two options
  - Cancel the trial immediately. If the user changes their mind, they’ll have to start a new subscription and do the e-mandate again. You can't [pause](https://razorpay.com/docs/api/payments/subscriptions/pause-subscription) a subscription that’s in trial.
  - Trigger the cancellation via a cronjob right before its billed. If your worker goes down, the customer gets charged in spite of them having “cancelled”.
- [`subscription.authenticated`](https://razorpay.com/docs/webhooks/subscriptions) can arrive late.
  - You’ll wanna have a [browser callback](https://razorpay.com/docs/payments/subscriptions/integration-guide) triggered flow if you want your customer to get entitlement immediately.
  - You’ll need to ensure [idempotency](https://razorpay.com/docs/webhooks/best-practices) when the webhook event does arrive.
- If you’re building AI applications that involve having an automatic top-up system. You’ll want to use [Recurring Payments](https://razorpay.com/docs/payments/recurring-payments).
  - This is an on-demand feature. You’ll have to reach out to razorpay support to activate it for your account.
    - You’ll find the warning about it being an on-demand feature only on the [create a recurring payment](https://razorpay.com/docs/payments/recurring-payments/create) subpage instead of it being clearly listed in the [overview](https://razorpay.com/docs/payments/recurring-payments). One of my many gripes with the razorpay documentation.
    - Also if you try making a request to [`payments/create/recurring`](https://razorpay.com/docs/api/payments/recurring-payments/cards/create-subsequent-payments), you get a not found instead of a forbidden error. Something to keep in mind before you start scrambling through your code for typos.
  - An account can have either Recurring Payments OR [Subscriptions](https://razorpay.com/docs/payments/subscriptions) enabled. Not both.
    - The above information is disclosed nowhere in their documentation.
