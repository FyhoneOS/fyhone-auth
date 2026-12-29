// Copyright 2026 The Casdoor Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package controllers

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/casdoor/casdoor/form"
	"github.com/casdoor/casdoor/idp"
	"github.com/casdoor/casdoor/object"
	"github.com/casdoor/casdoor/util"
	"golang.org/x/oauth2"
)

const (
	oauthPendingSessionKey  = "oauthPendingSignin"
	oauthSelectOrganization = "SelectOrganization"
	oauthSignupOrganization = "SignupOrganization"
	oauthCompleteMethod     = "complete-oauth"
)

type oauthPendingToken struct {
	AccessToken  string    `json:"accessToken"`
	TokenType    string    `json:"tokenType"`
	RefreshToken string    `json:"refreshToken"`
	Expiry       time.Time `json:"expiry"`
}

type oauthPendingSignin struct {
	Application string             `json:"application"`
	Provider    string             `json:"provider"`
	Method      string             `json:"method"`
	Type        string             `json:"type"`
	Language    string             `json:"language"`
	UserInfo    *idp.UserInfo      `json:"userInfo"`
	Token       *oauthPendingToken `json:"token"`
	UserIds     []string           `json:"userIds"`
	Signup      bool               `json:"signup"`
}

func pendingTokenFromOAuth(token *oauth2.Token) *oauthPendingToken {
	if token == nil {
		return nil
	}
	return &oauthPendingToken{
		AccessToken:  token.AccessToken,
		TokenType:    token.TokenType,
		RefreshToken: token.RefreshToken,
		Expiry:       token.Expiry,
	}
}

func (pending *oauthPendingSignin) oauthToken() *oauth2.Token {
	if pending == nil || pending.Token == nil {
		return nil
	}
	return &oauth2.Token{
		AccessToken:  pending.Token.AccessToken,
		TokenType:    pending.Token.TokenType,
		RefreshToken: pending.Token.RefreshToken,
		Expiry:       pending.Token.Expiry,
	}
}

func (c *ApiController) saveOAuthPendingSignin(pending *oauthPendingSignin) {
	c.SetSession(oauthPendingSessionKey, util.StructToJson(pending))
}

func (c *ApiController) loadOAuthPendingSignin() *oauthPendingSignin {
	raw := c.GetSession(oauthPendingSessionKey)
	if raw == nil {
		return nil
	}
	text, ok := raw.(string)
	if !ok || text == "" {
		return nil
	}
	pending := &oauthPendingSignin{}
	if err := json.Unmarshal([]byte(text), pending); err != nil {
		return nil
	}
	return pending
}

func (c *ApiController) clearOAuthPendingSignin() {
	c.DelSession(oauthPendingSessionKey)
}

func providerBindingRule(providerItem *object.ProviderItem, provider *object.Provider) []string {
	if providerItem.BindingRule == nil {
		if provider.Type == "DingTalk" {
			return []string{"Email", "Phone", "Name"}
		}
		return []string{"Email", "Phone"}
	}
	return *providerItem.BindingRule
}

func (c *ApiController) resolveProviderSigninUsers(application *object.Application, organization string, provider *object.Provider, providerItem *object.ProviderItem, userInfo *idp.UserInfo) ([]*object.User, error) {
	users, err := object.GetUsersByProviderAccount(application, organization, provider, userInfo.Id, userInfo.Extra)
	if err != nil || len(users) > 0 {
		return users, err
	}

	rules := providerBindingRule(providerItem, provider)
	users, err = object.GetUsersByProviderBinding(application, organization, provider, rules, userInfo.Email, userInfo.EmailVerified, userInfo.Phone, userInfo.PhoneVerified, userInfo.CountryCode, userInfo.Username, userInfo.UnionId)
	if err != nil {
		return nil, err
	}
	return users, nil
}

func (c *ApiController) answerOAuthOrganizationChoice(application *object.Application, provider *object.Provider, authForm *form.AuthForm, userInfo *idp.UserInfo, token *oauth2.Token, users []*object.User, signup bool) {
	userIds := []string{}
	for _, user := range users {
		if user != nil {
			userIds = append(userIds, user.GetId())
		}
	}
	c.saveOAuthPendingSignin(&oauthPendingSignin{
		Application: application.Name,
		Provider:    provider.Name,
		Method:      authForm.Method,
		Type:        authForm.Type,
		Language:    authForm.Language,
		UserInfo:    userInfo,
		Token:       pendingTokenFromOAuth(token),
		UserIds:     userIds,
		Signup:      signup,
	})

	if signup {
		c.ResponseOk(oauthSignupOrganization)
		return
	}

	organizations, err := object.GetSigninOrganizationsForUsers(users)
	if err != nil {
		c.ResponseError(err.Error())
		return
	}
	c.ResponseOk(oauthSelectOrganization, organizations)
}

func (c *ApiController) resolveSignupOrganization(application *object.Application, authForm *form.AuthForm) (*object.Organization, *object.Invitation, *object.Organization, error) {
	createdOrganization := (*object.Organization)(nil)
	var invitation *object.Invitation

	if application.RequiresSignupOrganizationChoice() {
		if authForm.CreateOrganization {
			if !application.IsSelfSignupEnabled() {
				return nil, nil, nil, fmt.Errorf("%s", c.T("account:The application does not allow creating an organization"))
			}
			if !allowSigninOrganizationLookup(util.GetClientIpFromRequest(c.Ctx.Request)) {
				return nil, nil, nil, fmt.Errorf("%s", c.T("auth:Too many requests, please try again later"))
			}
			count, err := object.GetOrganizationCount("", "", "", "")
			if err != nil {
				return nil, nil, nil, err
			}
			if err = checkQuotaForOrganization(int(count)); err != nil {
				return nil, nil, nil, err
			}
			createdOrganization, err = object.CreateSignupOrganization(authForm.OrganizationDisplayName, application, c.GetAcceptLanguage())
			if err != nil {
				return nil, nil, nil, err
			}
			authForm.Organization = createdOrganization.Name
			authForm.InvitationCode = ""
		} else if strings.TrimSpace(authForm.InvitationCode) != "" {
			found, msg := object.FindSignupInvitation(application, authForm.InvitationCode, c.GetAcceptLanguage())
			if msg != "" {
				return nil, nil, nil, fmt.Errorf("%s", msg)
			}
			invitation = found
			authForm.Organization = invitation.Owner
		} else {
			return nil, nil, nil, fmt.Errorf("%s", c.T("account:Please create an organization or enter an invitation code"))
		}
	}

	organization, err := object.GetOrganization(util.GetId("admin", authForm.Organization))
	if err != nil {
		if createdOrganization != nil {
			_, _ = object.DeleteOrganization(createdOrganization)
		}
		return nil, nil, nil, err
	}
	if organization == nil {
		if createdOrganization != nil {
			_, _ = object.DeleteOrganization(createdOrganization)
		}
		return nil, nil, nil, fmt.Errorf(c.T("auth:The organization: %s does not exist"), authForm.Organization)
	}
	if invitation == nil && createdOrganization == nil {
		var msg string
		invitation, msg = object.CheckInvitationCode(application, organization, authForm, c.GetAcceptLanguage())
		if msg != "" {
			return nil, nil, nil, fmt.Errorf("%s", msg)
		}
	}
	return organization, invitation, createdOrganization, nil
}

func (c *ApiController) createOAuthSignupUser(application *object.Application, organization *object.Organization, provider *object.Provider, providerItem *object.ProviderItem, userInfo *idp.UserInfo, authForm *form.AuthForm, invitation *object.Invitation, createdOrganization *object.Organization) (*object.User, error) {
	userInfo.Email = strings.ToLower(userInfo.Email)
	if msg := object.CheckSignupEmailDomain(organization, userInfo.Email, c.GetAcceptLanguage()); msg != "" {
		return nil, fmt.Errorf("%s", msg)
	}

	if userInfo.Email != "" {
		emailUser, err := object.GetUserByField(organization.Name, "email", userInfo.Email)
		if err != nil {
			return nil, err
		}
		if emailUser != nil {
			return nil, fmt.Errorf("%s", c.T("check:Email already exists"))
		}
	}
	if userInfo.Phone != "" {
		phoneUser, err := object.GetUserByPhoneAndCountryCode(organization.Name, userInfo.Phone, userInfo.CountryCode)
		if err != nil {
			return nil, err
		}
		if phoneUser != nil {
			return nil, fmt.Errorf("%s", c.T("check:Phone already exists"))
		}
	}

	if organization.UseEmailAsUsername && userInfo.Email != "" {
		userInfo.Username = userInfo.Email
	}
	if userInfo.Username == "" {
		userInfo.Username = util.GenerateId()
	}

	tmpUser, err := object.GetUser(util.GetId(organization.Name, userInfo.Username))
	if err != nil {
		return nil, err
	}
	if tmpUser != nil {
		uidStr := strings.Split(util.GenerateUUID(), "-")
		userInfo.Username = fmt.Sprintf("%s_%s", userInfo.Username, uidStr[1])
	}

	count, err := object.GetUserCount(organization.Name, "", "", "", "")
	if err != nil {
		return nil, err
	}
	initScore, err := organization.GetInitScore()
	if err != nil {
		return nil, fmt.Errorf(c.T("account:Get init score failed, error: %w"), err)
	}

	userId := userInfo.Id
	if userId == "" {
		userId = util.GenerateId()
	}
	invitationName := ""
	if invitation != nil {
		invitationName = invitation.Name
	}

	user := &object.User{
		Owner:             organization.Name,
		Name:              userInfo.Username,
		CreatedTime:       util.GetCurrentTime(),
		Id:                userId,
		Type:              "normal-user",
		DisplayName:       userInfo.DisplayName,
		Avatar:            userInfo.AvatarUrl,
		Address:           []string{},
		Email:             userInfo.Email,
		EmailVerified:     userInfo.EmailVerified,
		Phone:             userInfo.Phone,
		PhoneVerified:     userInfo.Phone != "" && userInfo.PhoneVerified,
		CountryCode:       userInfo.CountryCode,
		Region:            userInfo.CountryCode,
		Language:          authForm.Language,
		Score:             initScore,
		IsAdmin:           createdOrganization != nil,
		IsForbidden:       false,
		IsDeleted:         false,
		SignupApplication: application.Name,
		Properties:        map[string]string{"no": strconv.Itoa(int(count + 2))},
		Invitation:        invitationName,
		InvitationCode:    authForm.InvitationCode,
		RegisterType:      "Application Signup",
		RegisterSource:    fmt.Sprintf("%s/%s", organization.Name, application.Name),
	}

	if invitation != nil && invitation.SignupGroup != "" {
		user.Groups = []string{invitation.SignupGroup}
	} else if providerItem.SignupGroup != "" {
		user.Groups = []string{providerItem.SignupGroup}
	} else if application.DefaultGroup != "" {
		user.Groups = []string{application.DefaultGroup}
	}
	if application.DefaultTag != "" && user.Tag == "" {
		user.Tag = application.DefaultTag
	}

	application.ApplySignupApproval(user)
	if deny := object.RunSignupFlows(user, application.Name, util.GetClientIpFromRequest(c.Ctx.Request), c.Ctx.Request, object.FlowTriggerPreSignup); deny != "" {
		return nil, fmt.Errorf("%s", deny)
	}

	affected, err := object.AddUser(user, c.GetAcceptLanguage())
	if err != nil {
		return nil, err
	}
	if !affected {
		return nil, fmt.Errorf(c.T("auth:Failed to create user, user information is invalid: %s"), util.StructToJson(user))
	}
	object.RunSignupFlows(user, application.Name, util.GetClientIpFromRequest(c.Ctx.Request), c.Ctx.Request, object.FlowTriggerPostSignup)

	if invitation != nil {
		invitation.UsedCount += 1
		_, err = object.UpdateInvitation(invitation.GetId(), invitation, c.GetAcceptLanguage())
		if err != nil {
			return nil, err
		}
	}
	return user, nil
}

func (c *ApiController) finishProviderSignin(application *object.Application, organization *object.Organization, user *object.User, provider *object.Provider, userInfo *idp.UserInfo, token *oauth2.Token, authForm *form.AuthForm, signup bool) {
	_, err := object.SetUserOAuthProperties(organization, user, provider.Type, userInfo, token, provider.UserMapping)
	if err != nil {
		c.ResponseError(err.Error())
		return
	}
	err = object.SaveVaultCredential(user, provider, token)
	if err != nil {
		c.ResponseError(err.Error())
		return
	}
	_, err = linkUserByProvider(user, provider, userInfo.Id)
	if err != nil {
		c.ResponseError(err.Error())
		return
	}

	c.setSigninProvider(user, provider.Name)
	c.addAuthMethods("fed")
	if checkMfaEnableForSignin(c, user, organization, "", application.IsMfaSkippedForProvider(provider.Name)) {
		return
	}

	resp := c.HandleLoggedIn(application, user, authForm)
	c.Ctx.Input.SetParam("recordUserId", user.GetId())
	if signup {
		c.Ctx.Input.SetParam("recordSignup", "true")
	}
	c.Data["json"] = resp
	c.clearOAuthPendingSignin()
}

func (c *ApiController) completeOAuthSignin(authForm *form.AuthForm) {
	pending := c.loadOAuthPendingSignin()
	if pending == nil || pending.UserInfo == nil {
		c.ResponseError(c.T("auth:Please sign in again"))
		return
	}

	application, err := object.GetApplication(util.GetId("admin", pending.Application))
	if err != nil {
		c.ResponseError(err.Error())
		return
	}
	if application == nil {
		c.ResponseError(fmt.Sprintf(c.T("auth:The application: %s does not exist"), pending.Application))
		return
	}

	provider, err := object.GetProvider(util.GetId("admin", pending.Provider))
	if err != nil {
		c.ResponseError(err.Error())
		return
	}
	if provider == nil {
		c.ResponseError(fmt.Sprintf(c.T("auth:The provider: %s does not exist"), pending.Provider))
		return
	}
	providerItem := application.GetProviderItem(provider.Name)
	if providerItem == nil || !providerItem.IsProviderVisible() {
		c.ResponseError(fmt.Sprintf(c.T("auth:The provider: %s is not enabled for the application"), provider.Name))
		return
	}

	authForm.Application = pending.Application
	authForm.Provider = pending.Provider
	authForm.Type = pending.Type
	if authForm.Language == "" {
		authForm.Language = pending.Language
	}

	if pending.Signup {
		if !application.EnableSignUp || (!application.RequiresSignupOrganizationChoice() && !application.IsSignupAllowedFor(application.Organization)) {
			c.ResponseError(fmt.Sprintf(c.T("auth:The account for provider: %s and username: %s (%s) does not exist and is not allowed to sign up as new account, please contact your IT support"), provider.Type, pending.UserInfo.Username, pending.UserInfo.DisplayName))
			return
		}
		if !providerItem.CanSignUp {
			c.ResponseError(fmt.Sprintf(c.T("auth:The account for provider: %s and username: %s (%s) does not exist and is not allowed to sign up as new account via %s, please use another way to sign up"), provider.Type, pending.UserInfo.Username, pending.UserInfo.DisplayName, provider.Type))
			return
		}

		organization, invitation, createdOrganization, resolveErr := c.resolveSignupOrganization(application, authForm)
		if resolveErr != nil {
			c.ResponseError(resolveErr.Error())
			return
		}
		user, createErr := c.createOAuthSignupUser(application, organization, provider, providerItem, pending.UserInfo, authForm, invitation, createdOrganization)
		if createErr != nil {
			if createdOrganization != nil {
				_, _ = object.DeleteOrganization(createdOrganization)
			}
			c.ResponseError(createErr.Error())
			return
		}
		c.finishProviderSignin(application, organization, user, provider, pending.UserInfo, pending.oauthToken(), authForm, true)
		return
	}

	users := []*object.User{}
	for _, userId := range pending.UserIds {
		user, userErr := object.GetUser(userId)
		if userErr != nil {
			c.ResponseError(userErr.Error())
			return
		}
		if user != nil {
			users = append(users, user)
		}
	}
	user := object.PickUserInOrganization(users, authForm.Organization)
	if user == nil {
		c.ResponseError(c.T("auth:Please choose an organization to sign in"))
		return
	}
	organization, err := object.GetOrganization(util.GetId("admin", user.Owner))
	if err != nil {
		c.ResponseError(err.Error())
		return
	}
	c.finishProviderSignin(application, organization, user, provider, pending.UserInfo, pending.oauthToken(), authForm, false)
}
