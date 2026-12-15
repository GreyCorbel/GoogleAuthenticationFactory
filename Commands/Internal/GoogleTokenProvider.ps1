<#
.SYNOPSIS
Internal token provider used by the module public commands.

.DESCRIPTION
`GoogleTokenProvider` encapsulates token acquisition, caching, refresh logic,
and token diagnostics for Google APIs. It supports two authentication flows:

- `ClientSecret`: Service account JSON private key flow (optionally with user impersonation).
- `AadFederated`: Azure AD token exchange with Google STS (optionally followed by
	service account access token generation).

The class is internal to the module and is created by `New-GoogleAuthenticationFactory`.
#>
class GoogleTokenProvider
{
    [string] $Name
	[string[]] $Scopes
	[string] $FlowType
	hidden $token
	hidden [PSCustomObject]$Configuration

	# Initializes provider configuration for service-account JSON authentication.
	# The JSON must contain `client_email` and `private_key` fields.
	GoogleTokenProvider([string]$googleAccessJson , [string[]]$scopes, $TargetUserEmail, $Name, $AiLogger = $null)
	{
		$this.FlowType = 'ClientSecret'
		$this.Name = $Name
		$this.Scopes = $scopes
		$Credential = ConvertFrom-Json -InputObject $GoogleAccessJson -Depth 10
		$this.Configuration = [PSCustomObject]@{
			AiLogger = $AiLogger
			ServiceAccountEmail = $Credential.client_email
			TargetUserEmail = $TargetUserEmail
			PrivateKey = $Credential.private_key -replace '-----BEGIN PRIVATE KEY-----\n' -replace '\n-----END PRIVATE KEY-----\n' -replace '\n'
		}
	}
	
	# Initializes provider configuration for Azure AD federated authentication.
	# The provider can optionally exchange the federated token for a native
	# service-account token when ServiceAccountEmail is supplied.
	GoogleTokenProvider([object]$aadFactory , [string]$aadAccessToken, [string]$workloadIdentityProviderResourceId, [string]$saEmail,  [string[]]$scopes, $Name, $AiLogger = $null)
	{
		$this.FlowType = 'AadFederated'
		$this.Name = $Name
		$this.Scopes = $scopes
		$this.Configuration = [PSCustomObject]@{
			AiLogger = $AiLogger
			ServiceAccountEmail = $saEmail
			AadFactory = $aadFactory
			AadAccessToken = $aadAccessToken
			WorkloadIdentityProviderResourceId = $workloadIdentityProviderResourceId
		}
	}

	# Returns a cached token when valid, otherwise acquires a new one.
	# Set ForceRefresh to bypass cache and always request a new token.
	[PSCustomObject]GetAccessToken([bool]$ForceRefresh)
	{
		if($null -eq $this.token -or $this.token.expiration_time -lt ([DateTime]::UtcNow) -or $ForceRefresh)
		{
			switch($this.FlowType)
			{
				'AadFederated'
				{
					$tokenUri = "https://sts.googleapis.com/v1/token"
					Write-Verbose "Getting Google STS token using Azure AD federated credentials"
					$aadToken = if(-not [string]::IsNullOrEmpty($this.Configuration.AadAccessToken)) 
                        { 
                            [PSCustomObject]@{ AccessToken = $this.Configuration.AadAccessToken } 
                        } 
                        else 
                        { 
                            Get-AadToken -factory $this.Configuration.AadFactory 
                        }
					$payload = @{
						grant_type         = "urn:ietf:params:oauth:grant-type:token-exchange"
						audience           = $this.Configuration.WorkloadIdentityProviderResourceId
						subject_token_type = "urn:ietf:params:oauth:token-type:jwt"
						subject_token      = $aadToken.AccessToken
						scope              = 'https://www.googleapis.com/auth/cloud-platform'   #($this.Scopes -join " ")
						requested_token_type = 'urn:ietf:params:oauth:token-type:access_token'
					}
					Write-Verbose "Calling Google API to get access token: $tokenUri"
					$this.token = $this.CallGoogleTokenApi($tokenUri, 'POST', $null, ($payload | ConvertTo-Json), "application/json")

					if(-not [string]::IsNullOrEmpty($this.Configuration.ServiceAccountEmail))
					{
						#try to exchange federated token for native google token
						Write-Verbose "Exchanging federated token for native Google access token with service account email $($this.Configuration.ServiceAccountEmail)"
						$tokenUri = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/$($this.Configuration.ServiceAccountEmail)`:generateAccessToken"
						$payload = @{
							"scope"= $this.Scopes
							"lifetime"= "3600s"
						}
						$headers = @{
							Authorization = "$($this.token.token_type) $($this.token.access_token)"
						}
						$finaltoken = $this.CallGoogleTokenApi($tokenUri, 'POST', $headers, ($payload | ConvertTo-Json)	, "application/json")
						#token comes in different shape from this endpoint, we need to map it back to the same shape as the original token for caching and later use
						$this.token.access_token = $finaltoken.accessToken
						$this.token.expiration_time = $finaltoken.expireTime
					}
					break;
				}
				'ClientSecret'
				{
					Write-Verbose "Getting Google access token using client secret flow"
		            Write-Verbose "Fetching new access token for Google API"
					$tokenUri = "https://oauth2.googleapis.com/token"
					$header = @{
						alg = "RS256"
						typ = "JWT"
					}
					$headerBase64 = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes(($header | ConvertTo-Json)))
					$timestamp = [Math]::Round((Get-Date -UFormat %s))
					
					$claimSet = @{
						iss   = $this.Configuration.ServiceAccountEmail
						scope = ($this.Scopes -join " ")
						aud   = "https://oauth2.googleapis.com/token"
						exp   = $timestamp + 3600
						iat   = $timestamp
					}
					if(-not [string]::IsNullOrEmpty($this.Configuration.TargetUserEmail))
					{
						$claimSet.sub = $this.Configuration.TargetUserEmail
					}
					$claimSetBase64 = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes(($claimSet | ConvertTo-Json)))
					$signatureInput = $headerBase64 + "." + $claimSetBase64
					$signatureBytes = [System.Text.Encoding]::UTF8.GetBytes($signatureInput)
					$privateKeyBytes = [System.Convert]::FromBase64String($this.Configuration.PrivateKey)
					$bytesRead = $null
					$rsaProvider = [System.Security.Cryptography.RSA]::Create()
					if($global:PSEdition -eq 'Core')
					{
						$rsaProvider.ImportPkcs8PrivateKey($privateKeyBytes, [ref]$bytesRead)
					}
					else
					{
						$rsaProvider = $this.ImportPkcs8PrivateKeyNetFramework($privateKeyBytes)
					}
					$signature = $rsaProvider.SignData($signatureBytes, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
					$signatureBase64 = [System.Convert]::ToBase64String($signature)
					$jwt = $headerBase64 + "." + $claimSetBase64 + "." + $signatureBase64
					$body = @{
						grant_type = "urn:ietf:params:oauth:grant-type:jwt-bearer"
						assertion  = $jwt
					}
					Write-Verbose "Calling Google API to get access token: $tokenUri"
					$this.token = $this.CallGoogleTokenApi($tokenUri, 'POST', $null, $body, "application/x-www-form-urlencoded")
					
					break;
				}
				default
				{
					throw "Unsupported flow type: $($this.FlowType)"
				}
			}
		}
		return $this.Token
	}

	# Validates the current token by calling Google's tokeninfo endpoint.
	# Returns token metadata when validation succeeds.
    [PSCustomObject]TestAccessToken()
    {
		if($this.FlowType -eq 'AadFederated' -and [string]::IsNullOrEmpty($this.Configuration.ServiceAccountEmail))
		{
			Write-Warning "Test-GoogleAccessToken is not supported for Federated access tokens"
			return $null
		}
		$t = $this.GetAccessToken($false)
		$headers = @{
			Authorization = "$($t.token_type) $($t.access_token)"
		}
        $tokenUri = 'https://www.googleapis.com/oauth2/v3/tokeninfo'
        Write-Verbose "Calling Google API to test access token: $tokenUri"
        $requestStart = Get-Date -AsUTC
		$response = Invoke-WebRequest -Uri $tokenUri -Headers $headers -SkipHttpErrorCheck
        if($this.AiLogger)
        {
            Write-AiDependency -Target 'GoogleAuth' -DependencyType 'HTTP' -Name 'TestAccessToken' `
				-Data $tokenUri -Start $requestStart `
				-ResultCode $response.StatusCode.ToString() `
				-Success ($response.StatusCode -eq [System.Net.HttpStatusCode]::OK) `
				-Connection $this.AiLogger
        }
		if($response.StatusCode -ne [System.Net.HttpStatusCode]::OK)
		{
			$ex = new-object System.Net.Http.HttpRequestException( $response.Content, $null, $response.StatusCode )
			throw $ex
		}
		return ($response.Content | ConvertFrom-Json)
    }

	hidden [System.Security.Cryptography.RSA] ImportPkcs8PrivateKeyNetFramework([byte[]]$privateKeyBytes)
	{
		$offset = 0
		$this.ReadAsn1Element($privateKeyBytes, [ref]$offset, 0x30) | Out-Null
		$this.ReadAsn1Integer($privateKeyBytes, [ref]$offset) | Out-Null

		$algIdBytes = $this.ReadAsn1Element($privateKeyBytes, [ref]$offset, 0x30)
		$algOffset = 0
		$oid = $this.ParseAsn1Oid($algIdBytes, [ref]$algOffset)
		if($oid -ne '1.2.840.113549.1.1.1')
		{
			throw "Unsupported private key algorithm: $oid"
		}
		$this.ReadAsn1Element($algIdBytes, [ref]$algOffset, 0x05) | Out-Null

		$privateKeyBytes = $this.ReadAsn1Element($privateKeyBytes, [ref]$offset, 0x04)
		$innerOffset = 0
		$this.ReadAsn1Element($privateKeyBytes, [ref]$innerOffset, 0x30) | Out-Null
		$this.ReadAsn1Integer($privateKeyBytes, [ref]$innerOffset) | Out-Null

		$rsaParams = [System.Security.Cryptography.RSAParameters]@{
			Modulus    = $this.ReadAsn1Integer($privateKeyBytes, [ref]$innerOffset)
			Exponent   = $this.ReadAsn1Integer($privateKeyBytes, [ref]$innerOffset)
			D          = $this.ReadAsn1Integer($privateKeyBytes, [ref]$innerOffset)
			P          = $this.ReadAsn1Integer($privateKeyBytes, [ref]$innerOffset)
			Q          = $this.ReadAsn1Integer($privateKeyBytes, [ref]$innerOffset)
			DP         = $this.ReadAsn1Integer($privateKeyBytes, [ref]$innerOffset)
			DQ         = $this.ReadAsn1Integer($privateKeyBytes, [ref]$innerOffset)
			InverseQ   = $this.ReadAsn1Integer($privateKeyBytes, [ref]$innerOffset)
		}

		$rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider
		$rsa.ImportParameters($rsaParams)
		return $rsa
	}

	hidden [byte[]] ReadAsn1Element([byte[]]$data, [ref]$offset, [byte]$expectedTag)
	{
		if($data[$offset.Value] -ne $expectedTag)
		{
			throw "Unexpected ASN.1 tag at offset $($offset.Value): expected 0x$([Convert]::ToString($expectedTag,16)), got 0x$([Convert]::ToString($data[$offset.Value],16))"
		}
		$offset.Value++
		$length = $this.ReadAsn1Length($data, [ref]$offset)
		$value = $data[$offset.Value..($offset.Value + $length - 1)]
		$offset.Value += $length
		return $value
	}

	hidden [byte[]] ReadAsn1Integer([byte[]]$data, [ref]$offset)
	{
		return $this.ReadAsn1Element($data, [ref]$offset, 0x02)
	}

	hidden [int] ReadAsn1Length([byte[]]$data, [ref]$offset)
	{
		$lengthByte = $data[$offset.Value]
		$offset.Value++
		if(($lengthByte -band 0x80) -eq 0)
		{
			return $lengthByte
		}
		$lengthBytes = $lengthByte -band 0x7F
		if($lengthBytes -eq 0)
		{
			throw "Indefinite ASN.1 length encoding is not supported"
		}
		$length = 0
		for($i = 0; $i -lt $lengthBytes; $i++)
		{
			$length = ($length -shl 8) -bor $data[$offset.Value]
			$offset.Value++
		}
		return $length
	}

	hidden [string] ParseAsn1Oid([byte[]]$data, [ref]$offset)
	{
		if($data[$offset.Value] -ne 0x06)
		{
			throw "Expected OID at offset $($offset.Value)"
		}
		$offset.Value++
		$length = $this.ReadAsn1Length($data, [ref]$offset)
		$oidBytes = $data[$offset.Value..($offset.Value + $length - 1)]
		$offset.Value += $length
		if($oidBytes.Length -lt 1)
		{
			throw "Invalid OID encoding"
		}
		$first = [int]$oidBytes[0]
		$parts = @([math]::Floor($first / 40), $first % 40)
		$value = 0
		for($i = 1; $i -lt $oidBytes.Length; $i++)
		{
			$byte = $oidBytes[$i]
			$value = ($value -shl 7) -bor ($byte -band 0x7F)
			if(($byte -band 0x80) -eq 0)
			{
				$parts += $value
				$value = 0
			}
		}
		return $parts -join '.'
	}

	# Executes token-related HTTP calls and normalizes successful responses
	# into the module's `Google.AccessToken` shape.
	hidden [PSCustomObject] CallGoogleTokenApi($uri, $method,  $headers, $body, $contentType)
	{
		Write-Verbose "Calling Google API: $uri"
		$requestStart = Get-Date -AsUTC
		$response = Invoke-WebRequest `
						-Uri $uri `
						-Method $method `
						-Body $body `
						-Headers $headers `
						-ContentType $contentType `
						-SkipHttpErrorCheck
		if($response.StatusCode -eq [System.Net.HttpStatusCode]::OK)
		{
			if($this.AiLogger)
			{
				Write-AiDependency -Target 'GoogleAuth' -DependencyType 'HTTP' -Name 'GetAccessToken' -Data $uri -Start $requestStart -ResultCode 'Ok' -Success $true -Connection $this.AiLogger
			}
			#when succeeded, response is the token object, we add the expiration_time property to it for easier caching and check later
			$responseToken = $response.Content | ConvertFrom-Json 
			$responseToken | Add-Member -MemberType NoteProperty -Name expiration_time -Value ([DateTime]::UtcNow.AddSeconds($responseToken.expires_in))
			$responseToken.psobject.TypeNames.Insert(0,"Google.AccessToken")
			return $responseToken
		}
		else
		{
			if($this.AiLogger)
			{
				Write-AiDependency -Target 'GoogleAuth' -DependencyType 'HTTP' -Name 'GetAccessToken' -Data $uri -Start $requestStart -ResultCode $response.StatusCode.ToString() -Success $false -Connection $this.AiLogger
			}
			
			$ex = new-object System.Net.Http.HttpRequestException( $response.Content, $null, $response.StatusCode )
			throw $ex
		}
	}
}
