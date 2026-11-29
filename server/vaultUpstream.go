package main

import (
	"context"

	awsauth "github.com/hashicorp/vault/builtin/credential/aws"
	"github.com/hashicorp/vault/sdk/logical"
	log "github.com/sirupsen/logrus"

	"woehrl01/aws_auth_jwt/internal/logging"
)

type vaultUpstream struct {
	handleRequest func(ctx context.Context, req *logical.Request) (*logical.Response, error)
	storage       logical.Storage
}

func NewVaultUpstream() *vaultUpstream {
	configuration := setupVaultUpstreamConfig(settings.iamServerID)
	// Factory (unlike Backend) also runs Setup, which wires up the logger
	backend, err := awsauth.Factory(context.Background(), &logical.BackendConfig{
		Logger: logging.HCLog("vault-aws-auth"),
	})
	if err != nil {
		log.Fatalf("Could not create the vault aws auth backend: %s", err)
	}
	return &vaultUpstream{
		handleRequest: backend.HandleRequest,
		storage:       configuration,
	}
}

func (u *vaultUpstream) executeUpstreamLogin(ctx context.Context, requestData map[string]interface{}) UpstreamResponse {
	defer measureTime(stsBackendDuration)()

	// The backend expected that the role exsists in the storage, in order to allow the login
	// and handle the role specific logic later. We need to change the role to the "generic" role
	// in order to allow the login. After the login we can check if the user has access to the
	// requested role.
	// This is a workaround for the fact that the vault aws auth backend requires a valid role.
	copyRequestData := make(map[string]interface{})
	for key, value := range requestData {
		copyRequestData[key] = value
	}
	copyRequestData["role"] = "generic"

	// Execute the upstream login request
	upstreamResponse, err := u.handleRequest(ctx, &logical.Request{
		Storage:   u.storage,
		Operation: logical.UpdateOperation,
		Path:      "login",
		Data:      copyRequestData,
	})
	if err != nil {
		// errors (as opposed to error responses) are faults on our side, not rejected logins
		log.Errorf("Upstream login failed: %s", err)
	}

	if isSuccessfulLogin(upstreamResponse) {
		internal := upstreamResponse.Auth.InternalData
		roleArn, okArn := internal["canonical_arn"].(string)
		accountID, okAccount := internal["account_id"].(string)
		userID, okUser := internal["client_user_id"].(string)
		if !okArn || !okAccount || !okUser {
			log.Errorf("Upstream login response is missing identity data: %v", internal)
			return UpstreamResponse{
				LoginSucceeded: false,
				Error:          &UpstreamResponseError{},
			}
		}
		return UpstreamResponse{
			LoginSucceeded: true,
			Success: &UpstreamResponseSuccess{
				RoleArn:     roleArn,
				AccountId:   accountID,
				UserId:      userID,
				DisplayName: upstreamResponse.Auth.DisplayName,
			},
		}
	} else {
		errorMessage := ""
		if upstreamResponse != nil && upstreamResponse.Data != nil {
			errorMessage, _ = upstreamResponse.Data["error"].(string)
		}

		return UpstreamResponse{
			LoginSucceeded: false,
			Error: &UpstreamResponseError{
				ErrorMessage: errorMessage,
			},
		}
	}
}

func isSuccessfulLogin(response *logical.Response) bool {
	if response == nil {
		return false
	}

	if response.IsError() {
		return false
	}

	if response.Auth == nil {
		return false
	}

	if response.Auth.InternalData == nil {
		return false
	}

	return true
}
