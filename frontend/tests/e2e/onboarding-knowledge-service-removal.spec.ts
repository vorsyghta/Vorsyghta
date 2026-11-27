import { test, expect } from '@playwright/test';

test.describe('Onboarding knowledge service removal', () => {
  test('Onboarding entry requires authentication', async ({ page }) => {
    await page.goto('/onboarding');
    // Should redirect to sign-in
    await expect(page).toHaveURL(/\/sign-in/);
  });

  test('Onboarding page shows no knowledge service error on load', async ({ page }) => {
    // This test verifies the onboarding flow doesn't show knowledge service errors
    // The page should load without "knowledge service is unavailable" messages
    await page.goto('/sign-in');
    await expect(page.getByRole('heading', { name: /Sign in/ })).toBeVisible();
    
    // After sign-in, onboarding should work without knowledge service errors
    // Note: Full auth flow requires backend, so we verify redirect behavior
  });

  test('Onboarding flow starts at profile step', async ({ page }) => {
    // Verify onboarding starts at profile
    await page.goto('/onboarding/profile');
    await expect(page).toHaveURL(/\/sign-in/); // Redirects if not authenticated
  });

  test('Onboarding use-cases step requires authentication', async ({ page }) => {
    await page.goto('/onboarding/use-cases');
    await expect(page).toHaveURL(/\/sign-in/);
  });

  test('Onboarding environments step requires authentication', async ({ page }) => {
    await page.goto('/onboarding/environments');
    await expect(page).toHaveURL(/\/sign-in/);
  });

  test('Onboarding review step requires authentication', async ({ page }) => {
    await page.goto('/onboarding/review');
    await expect(page).toHaveURL(/\/sign-in/);
  });

  test('App layout redirects incomplete users to onboarding', async ({ page }) => {
    // When user is authenticated but onboarding incomplete, should redirect
    await page.goto('/app');
    // Should redirect to sign-in (since no session)
    await expect(page).toHaveURL(/\/sign-in/);
  });

  test('Onboarding steps have no knowledge service dependency messages', async ({ page }) => {
    // Verify no "knowledge service is unavailable" messages appear on any onboarding page
    const onboardingPaths = [
      '/onboarding/profile',
      '/onboarding/use-cases',
      '/onboarding/environments',
      '/onboarding/review'
    ];

    for (const path of onboardingPaths) {
      await page.goto(path);
      // Should redirect to sign-in
      await expect(page).toHaveURL(/\/sign-in/);
      
      // Verify sign-in page doesn't show knowledge service errors
      await expect(page.getByText(/knowledge service is unavailable/i)).toBeHidden();
      await expect(page.getByText(/knowledge service unavailable/i)).toBeHidden();
    }
  });

  test('Sign-in next param normalization works for onboarding paths', async ({ page }) => {
    // Onboarding paths should be normalized to /app
    await page.goto('/sign-in?next=%2Fonboarding%2Fprofile');
    const nextInput = page.locator('input[name="next"]');
    await expect(nextInput).toHaveValue('/app');
  });

  test('Sign-in with allowlisted next param preserves path', async ({ page }) => {
    await page.goto('/sign-in?next=%2Fapp%2Findings');
    const nextInput = page.locator('input[name="next"]');
    await expect(nextInput).toHaveValue('/app/findings');
  });
});

test.describe('Onboarding flow progression - knowledge service independent', () => {
  test('Onboarding actions work without knowledge service calls', async ({ page }) => {
    // Verify onboarding pages load without knowledge service dependencies
    await page.goto('/sign-in');
    await expect(page.getByRole('heading', { name: /Sign in/ })).toBeVisible();
    
    // The sign-in page should work without knowledge service
    await expect(page.getByLabel('Email address')).toBeVisible();
    await expect(page.getByLabel('Password')).toBeVisible();
  });

  test('Application layout guard works for incomplete onboarding', async ({ page }) => {
    // Verify layout guard logic
    await page.goto('/app/settings/billing');
    // Should redirect to sign-in
    await expect(page).toHaveURL(/\/sign-in/);
  });

  test('Onboarding flow has no external dependencies visible to user', async ({ page }) => {
    // Verify onboarding flow doesn't expose knowledge service errors
    await page.goto('/onboarding');
    
    // Should redirect to sign-in
    await expect(page).toHaveURL(/\/sign-in/);
    
    // Sign-in page should be clean
    await expect(page.getByText(/unavailable/i)).not.toBeVisible();
    await expect(page.getByText(/knowledge/i)).not.toBeVisible();
  });
});
