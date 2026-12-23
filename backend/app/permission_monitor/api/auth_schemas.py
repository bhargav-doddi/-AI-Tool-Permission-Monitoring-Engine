"""Strict schemas for public and administrative account lifecycle endpoints."""
from pydantic import Field, model_validator
from .schemas import StrictModel


class RegisterRequest(StrictModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=12, max_length=256)
    admin_invitation: str | None = Field(default=None, min_length=32, max_length=256)


class VerifyEmailRequest(StrictModel):
    token: str = Field(min_length=32, max_length=256)


class LoginRequest(StrictModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)
    totp_code: str | None = Field(default=None, pattern="^\\d{6}$")
    recovery_code: str | None = Field(default=None, min_length=16, max_length=32)

    @model_validator(mode="after")
    def _validate_mfa_choice(self):
        if self.totp_code and self.recovery_code:
            raise ValueError("Provide either totp_code or recovery_code, not both")
        return self


class ForgotPasswordRequest(StrictModel):
    email: str = Field(min_length=3, max_length=254)


class ResetPasswordRequest(StrictModel):
    token: str = Field(min_length=32, max_length=256)
    password: str = Field(min_length=12, max_length=256)


class AccountDecisionRequest(StrictModel):
    reason: str | None = Field(default=None, max_length=300)


class AccountStatusRequest(StrictModel):
    status: str = Field(pattern="^(active|suspended|disabled)$")
    reason: str | None = Field(default=None, max_length=300)


class RoleMutationRequest(StrictModel):
    role: str = Field(pattern="^(analyst|approver|auditor|evaluator|admin)$")


class AdminMfaConfirmRequest(StrictModel):
    enrollment_token: str = Field(min_length=32, max_length=2048)
    totp_code: str = Field(pattern="^\\d{6}$")


class AdminMfaSetupRequest(StrictModel):
    enrollment_token: str = Field(min_length=32, max_length=2048)


class RecoveryCodeGenerateRequest(StrictModel):
    password: str = Field(min_length=1, max_length=256)
    totp_code: str = Field(pattern="^\\d{6}$")
