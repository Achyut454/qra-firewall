use anchor_lang::prelude::*;
use anchor_spl::token::{self, Token, TokenAccount, Transfer};

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod qra_firewall {
    use super::*;

    /// Initialize the QRA Firewall program
    pub fn initialize(ctx: Context<Initialize>) -> Result<()> {
        let firewall_state = &mut ctx.accounts.firewall_state;
        firewall_state.authority = ctx.accounts.authority.key();
        firewall_state.risk_threshold = 70;
        firewall_state.min_delay_seconds = 300;
        firewall_state.max_delay_seconds = 86400;
        firewall_state.bump = *ctx.bumps.get("firewall_state").unwrap();
        Ok(())
    }

    /// Validate a transaction before execution
    pub fn validate_transaction(
        ctx: Context<ValidateTransaction>,
        target: Pubkey,
        amount: u64,
        data: Vec<u8>,
    ) -> Result<()> {
        let firewall_state = &ctx.accounts.firewall_state;
        let user = &ctx.accounts.user;

        // Get user risk score
        let user_risk = get_user_risk_score(user.key())?;

        // Calculate transaction risk score
        let risk_score = calculate_risk_score(target, amount, &data, user_risk)?;

        // Check against risk threshold
        if risk_score > firewall_state.risk_threshold {
            emit!(TransactionBlocked {
                user: user.key(),
                target,
                risk_score,
                reason: "Risk score exceeds threshold".to_string(),
            });
            return err!(QRAFirewallError::TransactionBlocked);
        }

        // Check policy compliance
        if !check_policy_compliance(target, amount, &data)? {
            emit!(TransactionBlocked {
                user: user.key(),
                target,
                risk_score,
                reason: "Policy violation".to_string(),
            });
            return err!(QRAFirewallError::PolicyViolation);
        }

        emit!(TransactionApproved {
            user: user.key(),
            target,
            risk_score,
        });

        Ok(())
    }

    /// Delay a high-risk transaction for additional review
    pub fn delay_transaction(
        ctx: Context<DelayTransaction>,
        target: Pubkey,
        amount: u64,
        data: Vec<u8>,
        delay_seconds: u64,
    ) -> Result<()> {
        let firewall_state = &ctx.accounts.firewall_state;
        let user = &ctx.accounts.user;

        require!(
            delay_seconds >= firewall_state.min_delay_seconds,
            QRAFirewallError::DelayTooShort
        );
        require!(
            delay_seconds <= firewall_state.max_delay_seconds,
            QRAFirewallError::DelayTooLong
        );

        let tx_hash = Pubkey::find_program_address(
            &[
                b"delayed_tx",
                target.as_ref(),
                &amount.to_le_bytes(),
                &Clock::get()?.unix_timestamp.to_le_bytes(),
                user.key().as_ref(),
            ],
            ctx.program_id,
        ).0;

        let delayed_tx = &mut ctx.accounts.delayed_transaction;
        delayed_tx.target = target;
        delayed_tx.amount = amount;
        delayed_tx.data = data;
        delayed_tx.user = user.key();
        delayed_tx.timestamp = Clock::get()?.unix_timestamp + delay_seconds as i64;
        delayed_tx.executed = false;

        emit!(TransactionDelayed {
            user: user.key(),
            target,
            delay_seconds,
        });

        Ok(())
    }

    /// Execute a delayed transaction after approval period
    pub fn execute_delayed_transaction(ctx: Context<ExecuteDelayedTransaction>) -> Result<()> {
        let delayed_tx = &ctx.accounts.delayed_transaction;
        let clock = Clock::get()?;

        require!(!delayed_tx.executed, QRAFirewallError::TransactionAlreadyExecuted);
        require!(
            clock.unix_timestamp >= delayed_tx.timestamp,
            QRAFirewallError::DelayPeriodNotElapsed
        );

        // Execute the transaction (simplified for demo)
        // In production, this would execute the actual transaction

        delayed_tx.executed = true;

        emit!(DelayedTransactionExecuted {
            user: delayed_tx.user,
            target: delayed_tx.target,
        });

        Ok(())
    }

    /// Update user risk score (called by AI engine)
    pub fn update_user_risk_score(
        ctx: Context<UpdateUserRiskScore>,
        new_risk_score: u8,
    ) -> Result<()> {
        require!(
            ctx.accounts.authority.key() == ctx.accounts.firewall_state.authority,
            QRAFirewallError::Unauthorized
        );
        require!(new_risk_score <= 100, QRAFirewallError::InvalidRiskScore);

        let user_risk = &mut ctx.accounts.user_risk_score;
        user_risk.risk_score = new_risk_score;
        user_risk.last_updated = Clock::get()?.unix_timestamp;

        Ok(())
    }

    /// Verify quantum-resistant signature
    pub fn verify_quantum_signature(
        ctx: Context<VerifyQuantumSignature>,
        message_hash: [u8; 32],
        pq_signature: Vec<u8>,
    ) -> Result<()> {
        let signature_state = &mut ctx.accounts.signature_state;

        require!(!signature_state.used, QRAFirewallError::SignatureAlreadyUsed);

        // Verify post-quantum signature (simplified for demo)
        if verify_pq_signature(&message_hash, &pq_signature)? {
            signature_state.used = true;
            signature_state.message_hash = message_hash;
            signature_state.verified_at = Clock::get()?.unix_timestamp;
        } else {
            return err!(QRAFirewallError::InvalidSignature);
        }

        Ok(())
    }
}

#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(
        init,
        payer = authority,
        space = 8 + FirewallState::INIT_SPACE,
        seeds = [b"firewall_state"],
        bump
    )]
    pub firewall_state: Account<'info, FirewallState>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ValidateTransaction<'info> {
    #[account(
        seeds = [b"firewall_state"],
        bump = firewall_state.bump,
    )]
    pub firewall_state: Account<'info, FirewallState>,
    pub user: Signer<'info>,
}

#[derive(Accounts)]
pub struct DelayTransaction<'info> {
    #[account(
        seeds = [b"firewall_state"],
        bump = firewall_state.bump,
    )]
    pub firewall_state: Account<'info, FirewallState>,
    pub user: Signer<'info>,
    #[account(
        init,
        payer = user,
        space = 8 + DelayedTransaction::INIT_SPACE,
        seeds = [
            b"delayed_tx",
            target.as_ref(),
            &amount.to_le_bytes(),
            &Clock::get()?.unix_timestamp.to_le_bytes(),
            user.key().as_ref(),
        ],
        bump
    )]
    pub delayed_transaction: Account<'info, DelayedTransaction>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ExecuteDelayedTransaction<'info> {
    #[account(
        seeds = [b"firewall_state"],
        bump = firewall_state.bump,
    )]
    pub firewall_state: Account<'info, FirewallState>,
    #[account(mut)]
    pub delayed_transaction: Account<'info, DelayedTransaction>,
    pub user: Signer<'info>,
}

#[derive(Accounts)]
pub struct UpdateUserRiskScore<'info> {
    #[account(
        seeds = [b"firewall_state"],
        bump = firewall_state.bump,
    )]
    pub firewall_state: Account<'info, FirewallState>,
    pub authority: Signer<'info>,
    #[account(
        init_if_needed,
        payer = authority,
        space = 8 + UserRiskScore::INIT_SPACE,
        seeds = [b"user_risk", user.key().as_ref()],
        bump
    )]
    pub user_risk_score: Account<'info, UserRiskScore>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct VerifyQuantumSignature<'info> {
    #[account(
        init_if_needed,
        payer = user,
        space = 8 + SignatureState::INIT_SPACE,
        seeds = [b"signature", &message_hash],
        bump
    )]
    pub signature_state: Account<'info, SignatureState>,
    pub user: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[account]
#[derive(InitSpace)]
pub struct FirewallState {
    pub authority: Pubkey,
    pub risk_threshold: u8,
    pub min_delay_seconds: u64,
    pub max_delay_seconds: u64,
    pub bump: u8,
}

#[account]
#[derive(InitSpace)]
pub struct DelayedTransaction {
    pub target: Pubkey,
    pub amount: u64,
    pub data: Vec<u8>,
    pub user: Pubkey,
    pub timestamp: i64,
    pub executed: bool,
}

#[account]
#[derive(InitSpace)]
pub struct UserRiskScore {
    pub user: Pubkey,
    pub risk_score: u8,
    pub last_updated: i64,
}

#[account]
#[derive(InitSpace)]
pub struct SignatureState {
    pub message_hash: [u8; 32],
    pub used: bool,
    pub verified_at: i64,
}

#[event]
pub struct TransactionBlocked {
    pub user: Pubkey,
    pub target: Pubkey,
    pub risk_score: u8,
    pub reason: String,
}

#[event]
pub struct TransactionApproved {
    pub user: Pubkey,
    pub target: Pubkey,
    pub risk_score: u8,
}

#[event]
pub struct TransactionDelayed {
    pub user: Pubkey,
    pub target: Pubkey,
    pub delay_seconds: u64,
}

#[event]
pub struct DelayedTransactionExecuted {
    pub user: Pubkey,
    pub target: Pubkey,
}

#[error_code]
pub enum QRAFirewallError {
    #[msg("Transaction blocked due to high risk")]
    TransactionBlocked,
    #[msg("Policy violation detected")]
    PolicyViolation,
    #[msg("Delay period too short")]
    DelayTooShort,
    #[msg("Delay period too long")]
    DelayTooLong,
    #[msg("Transaction already executed")]
    TransactionAlreadyExecuted,
    #[msg("Delay period not elapsed")]
    DelayPeriodNotElapsed,
    #[msg("Unauthorized operation")]
    Unauthorized,
    #[msg("Invalid risk score")]
    InvalidRiskScore,
    #[msg("Signature already used")]
    SignatureAlreadyUsed,
    #[msg("Invalid signature")]
    InvalidSignature,
}

// Helper functions
fn get_user_risk_score(user: Pubkey) -> Result<u8> {
    // This would query the user's risk score from storage
    // For demo purposes, return a default value
    Ok(50)
}

fn calculate_risk_score(
    target: Pubkey,
    amount: u64,
    data: &[u8],
    user_risk: u8,
) -> Result<u8> {
    let mut score = user_risk as u64;

    // Value-based risk
    if amount > 1_000_000_000 { // 1 SOL
        score += 10;
    }
    if amount > 10_000_000_000 { // 10 SOL
        score += 20;
    }

    // Data-based risk
    if !data.is_empty() {
        score += 15;
    }

    // Known malicious address check (simplified)
    if is_known_malicious(target)? {
        score += 50;
    }

    Ok(score.min(100) as u8)
}

fn check_policy_compliance(
    target: Pubkey,
    amount: u64,
    data: &[u8],
) -> Result<bool> {
    // Check default policy
    // In production, this would check against stored policies
    Ok(true)
}

fn is_known_malicious(target: Pubkey) -> Result<bool> {
    // This would be connected to the threat intelligence database
    // For demo purposes, return false
    Ok(false)
}

fn verify_pq_signature(message_hash: &[u8; 32], signature: &[u8]) -> Result<bool> {
    // Simplified post-quantum signature verification
    // In production, this would use actual PQC algorithms
    Ok(signature.len() > 0)
}
