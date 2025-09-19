/*
Infraestructura AWS con CDK Go

Este proyecto define una infraestructura completa en AWS que incluye:
- Autenticación con Amazon Cognito
- Función Lambda para procesamiento
- Base de datos Aurora Serverless v2 MySQL
- Configuración de red con VPC por defecto
- Grupos de seguridad personalizados

Autor: Hector Baquero
Versión: 1.0
*/
package main

import (
	"github.com/aws/aws-cdk-go/awscdk/v2"
	"github.com/aws/aws-cdk-go/awscdk/v2/awscognito"
	"github.com/aws/aws-cdk-go/awscdk/v2/awsec2"
	"github.com/aws/aws-cdk-go/awscdk/v2/awslambda"
	"github.com/aws/aws-cdk-go/awscdk/v2/awslogs"
	"github.com/aws/aws-cdk-go/awscdk/v2/awsrds"

	"fmt"

	"github.com/aws/constructs-go/constructs/v10"
	"github.com/aws/jsii-runtime-go"
)

// InfraestructuraAwsStackProps define las propiedades del stack de infraestructura
// Extiende las propiedades base de CDK para configuraciones adicionales
type InfraestructuraAwsStackProps struct {
	awscdk.StackProps
}

// NewInfraestructuraAwsStack crea un nuevo stack de infraestructura AWS
// que incluye todos los recursos necesarios para la aplicación Gambit:
// - Cognito User Pool para autenticación
// - Lambda function para procesamiento
// - Aurora Serverless v2 para base de datos
// - VPC y Security Groups para networking
func NewInfraestructuraAwsStack(scope constructs.Construct, id string, props *InfraestructuraAwsStackProps) awscdk.Stack {
	var sprops awscdk.StackProps
	if props != nil {
		sprops = props.StackProps
	}
	stack := awscdk.NewStack(scope, &id, &sprops)

	// =============================================================================
	// SECCIÓN 1: AUTENTICACIÓN CON AMAZON COGNITO
	// =============================================================================

	// Cognito User Pool: Servicio de autenticación y gestión de usuarios
	// Configurado para permitir registro con email y recuperación de contraseña
	userPool := awscognito.NewUserPool(stack, jsii.String("GambitUserPool"), &awscognito.UserPoolProps{
		UserPoolName: jsii.String("gambit"),
		SignInAliases: &awscognito.SignInAliases{
			Email: jsii.Bool(true),
		},
		AutoVerify: &awscognito.AutoVerifiedAttrs{
			Email: jsii.Bool(true),
		},
		KeepOriginal: &awscognito.KeepOriginalAttrs{
			Email: jsii.Bool(true),
		},
		AccountRecovery:   awscognito.AccountRecovery_EMAIL_ONLY,
		SelfSignUpEnabled: jsii.Bool(true),
		PasswordPolicy: &awscognito.PasswordPolicy{
			MinLength:        jsii.Number(8),
			RequireLowercase: jsii.Bool(true),
			RequireUppercase: jsii.Bool(true),
			RequireDigits:    jsii.Bool(true),
		},
		RemovalPolicy: awscdk.RemovalPolicy_DESTROY,
	})

	// Dominio personalizado para la interfaz de autenticación alojada
	// Permite acceder a las páginas de login/registro en: https://gambit-auth.auth.us-east-1.amazoncognito.com
	userPoolDomain := awscognito.NewUserPoolDomain(stack, jsii.String("GambitUserPoolDomain"), &awscognito.UserPoolDomainProps{
		UserPool: userPool,
		CognitoDomain: &awscognito.CognitoDomainOptions{
			DomainPrefix: jsii.String("gambit-auth"),
		},
	})

	// Cliente de aplicación para interactuar con Cognito
	// Configurado con OAuth2 y flujos de autenticación seguros
	userPoolClient := awscognito.NewUserPoolClient(stack, jsii.String("GambitUserPoolClient"), &awscognito.UserPoolClientProps{
		UserPool:           userPool,
		UserPoolClientName: jsii.String("GambitWebClient"),
		AuthFlows: &awscognito.AuthFlow{
			UserPassword: jsii.Bool(true),
			UserSrp:      jsii.Bool(true),
		},
		OAuth: &awscognito.OAuthSettings{
			Flows: &awscognito.OAuthFlows{
				AuthorizationCodeGrant: jsii.Bool(true),
				ImplicitCodeGrant:      jsii.Bool(true),
			},
			Scopes: &[]awscognito.OAuthScope{
				awscognito.OAuthScope_EMAIL(),
				awscognito.OAuthScope_OPENID(),
				awscognito.OAuthScope_PROFILE(),
			},
			CallbackUrls: &[]*string{
				jsii.String("https://example.com/callback"),
			},
			LogoutUrls: &[]*string{
				jsii.String("https://example.com/logout"),
			},
		},
		AccessTokenValidity:        awscdk.Duration_Hours(jsii.Number(24)),
		IdTokenValidity:            awscdk.Duration_Hours(jsii.Number(24)),
		EnableTokenRevocation:      jsii.Bool(true),
		GenerateSecret:             jsii.Bool(false),
		PreventUserExistenceErrors: jsii.Bool(true),
	})

	// =============================================================================
	// SECCIÓN 2: PROCESAMIENTO CON AWS LAMBDA
	// =============================================================================

	// Grupo de logs personalizado para la función Lambda
	// Configurado con retención de 1 semana para optimizar costos
	logGroup := awslogs.NewLogGroup(stack, jsii.String("GambitUserLogGroup"), &awslogs.LogGroupProps{
		LogGroupName:  jsii.String("/aws/lambda/InfraestructuraAwsStack-GambitUserLambda"),
		Retention:     awslogs.RetentionDays_ONE_WEEK,
		RemovalPolicy: awscdk.RemovalPolicy_DESTROY,
	})

	// Función Lambda para procesamiento de lógica de negocio
	// Ejecuta código Go 1.x desde un archivo ZIP
	// El ZIP debe contener el binario compilado para Linux
	lambdaFunc := awslambda.NewFunction(stack, jsii.String("GambitUserLambda"), &awslambda.FunctionProps{
		Runtime:  awslambda.Runtime_GO_1_X(),
		Handler:  jsii.String("main"), // Nombre del binario ejecutable en el ZIP
		Code:     awslambda.Code_FromAsset(jsii.String("./lambda-go/function.zip"), nil),
		LogGroup: logGroup,
	})

	// Dependencia explícita: el log group debe crearse antes que la Lambda
	lambdaFunc.Node().AddDependency(logGroup)

	// =============================================================================
	// SECCIÓN 3: RED Y CONECTIVIDAD
	// =============================================================================

	// Usar la VPC por defecto de la cuenta AWS
	// Evita crear recursos de red adicionales y reduce costos
	vpc := awsec2.Vpc_FromLookup(stack, jsii.String("DefaultVpc"), &awsec2.VpcLookupOptions{
		IsDefault: jsii.Bool(true),
	})

	// Security Group personalizado para la base de datos Aurora
	// Configurado para permitir acceso MySQL desde cualquier IP (solo desarrollo)
	databaseSG := awsec2.NewSecurityGroup(stack, jsii.String("DatabaseSecurityGroup"), &awsec2.SecurityGroupProps{
		Vpc:              vpc,
		Description:      jsii.String("Security group for Aurora MySQL database"),
		AllowAllOutbound: jsii.Bool(true),
	})

	// Permitir acceso MySQL desde cualquier IP (solo para desarrollo)
	databaseSG.AddIngressRule(
		awsec2.Peer_AnyIpv4(),
		awsec2.Port_Tcp(jsii.Number(3306)),
		jsii.String("MySQL access from anywhere"),
		jsii.Bool(false),
	)

	// =============================================================================
	// SECCIÓN 4: BASE DE DATOS AURORA SERVERLESS V2
	// =============================================================================

	// Aurora Serverless v2 con MySQL 8.0
	// Configuración optimizada para desarrollo con escalado automático (0.5-1 ACU)
	// Públicamente accesible para facilitar desarrollo y testing
	cluster := awsrds.NewDatabaseCluster(stack, jsii.String("GambitDatabase"), &awsrds.DatabaseClusterProps{
		Engine: awsrds.DatabaseClusterEngine_AuroraMysql(&awsrds.AuroraMysqlClusterEngineProps{
			Version: awsrds.AuroraMysqlEngineVersion_VER_3_08_2(),
		}),
		ClusterIdentifier:   jsii.String("gambit"),
		DefaultDatabaseName: jsii.String("gambit"),
		Vpc:                 vpc,
		VpcSubnets: &awsec2.SubnetSelection{
			SubnetType: awsec2.SubnetType_PUBLIC,
		},
		SecurityGroups: &[]awsec2.ISecurityGroup{
			databaseSG,
		},
		RemovalPolicy:      awscdk.RemovalPolicy_DESTROY,
		DeletionProtection: jsii.Bool(false),
		Writer: awsrds.ClusterInstance_ServerlessV2(jsii.String("writer"), &awsrds.ServerlessV2ClusterInstanceProps{
			ScaleWithWriter:    jsii.Bool(true),
			PubliclyAccessible: jsii.Bool(true),
		}),
		ServerlessV2MinCapacity: jsii.Number(0.5),
		ServerlessV2MaxCapacity: jsii.Number(1),
	})

	// =============================================================================
	// SECCIÓN 5: PERSONALIZACIÓN DE NOMBRES DE RECURSOS
	// =============================================================================

	// Personalizar nombres de recursos CloudFormation para mayor claridad
	// Evita nombres autogenerados con hashes aleatorios

	// Override para el log group
	logGroup.Node().DefaultChild().(awscdk.CfnResource).OverrideLogicalId(jsii.String("GambitUserLogGroup"))

	// Override para la función Lambda
	lambdaFunc.Node().DefaultChild().(awscdk.CfnResource).OverrideLogicalId(jsii.String("GambitUserLambda"))

	// Override para el rol de la Lambda
	lambdaFunc.Role().Node().DefaultChild().(awscdk.CfnResource).OverrideLogicalId(jsii.String("GambitUserLambdaRole"))

	// Override para Cognito User Pool
	userPool.Node().DefaultChild().(awscdk.CfnResource).OverrideLogicalId(jsii.String("GambitUserPool"))

	// Override para Cognito User Pool Client
	userPoolClient.Node().DefaultChild().(awscdk.CfnResource).OverrideLogicalId(jsii.String("GambitUserPoolClient"))

	// Override para Cognito User Pool Domain
	userPoolDomain.Node().DefaultChild().(awscdk.CfnResource).OverrideLogicalId(jsii.String("GambitUserPoolDomain"))

	// Override para Aurora Serverless Cluster
	cluster.Node().DefaultChild().(awscdk.CfnResource).OverrideLogicalId(jsii.String("GambitDatabase"))

	// Override para Database Security Group
	databaseSG.Node().DefaultChild().(awscdk.CfnResource).OverrideLogicalId(jsii.String("DatabaseSecurityGroup"))

	// =============================================================================
	// SECCIÓN 6: OUTPUTS DEL STACK
	// =============================================================================

	// Outputs con información crítica para conectarse a la base de datos
	// Estos valores se mostrarán después del deployment exitoso

	// Endpoint de conexión a la base de datos
	awscdk.NewCfnOutput(stack, jsii.String("DatabaseEndpoint"), &awscdk.CfnOutputProps{
		Value:       cluster.ClusterEndpoint().Hostname(),
		Description: jsii.String("Aurora cluster endpoint"),
	})

	port := cluster.ClusterEndpoint().Port()
	awscdk.NewCfnOutput(stack, jsii.String("DatabasePort"), &awscdk.CfnOutputProps{
		Value:       jsii.String(fmt.Sprintf("%f", *port)),
		Description: jsii.String("Aurora cluster port"),
	})

	awscdk.NewCfnOutput(stack, jsii.String("DatabaseName"), &awscdk.CfnOutputProps{
		Value:       jsii.String("gambit"),
		Description: jsii.String("Database name"),
	})

	awscdk.NewCfnOutput(stack, jsii.String("DatabaseSecretArn"), &awscdk.CfnOutputProps{
		Value:       cluster.Secret().SecretArn(),
		Description: jsii.String("Database credentials secret ARN in Secrets Manager"),
	})

	return stack
}

// =============================================================================
// FUNCIÓN PRINCIPAL Y CONFIGURACIÓN DE ENTORNO
// =============================================================================

// main es el punto de entrada de la aplicación CDK
// Inicializa la aplicación, crea el stack y genera los templates de CloudFormation
func main() {
	// Cerrar el runtime JSII al finalizar (requerido para CDK Go)
	defer jsii.Close()

	// Crear la aplicación CDK
	app := awscdk.NewApp(nil)

	// Instanciar el stack de infraestructura con configuración de entorno
	NewInfraestructuraAwsStack(app, "InfraestructuraAwsStack", &InfraestructuraAwsStackProps{
		awscdk.StackProps{
			Env: env(), // Configuración de cuenta y región AWS
		},
	})

	// Sintetizar los templates de CloudFormation
	app.Synth(nil)
}

// env determina el entorno de AWS (cuenta+región) donde se desplegará el stack
// Configuración explícita recomendada para entornos de producción
// Documentación: https://docs.aws.amazon.com/cdk/latest/guide/environments.html
func env() *awscdk.Environment {
	// CONFIGURACIÓN EXPLÍCITA (RECOMENDADA PARA PRODUCCIÓN)
	// Especifica exactamente la cuenta y región donde desplegar
	// Proporciona mayor control y previene deployments accidentales
	return &awscdk.Environment{
		Account: jsii.String("941184199282"), // Cuenta AWS específica
		Region:  jsii.String("us-east-1"),    // Región Virginia del Norte
	}

	// CONFIGURACIÓN DINÁMICA (ALTERNATIVA PARA DESARROLLO)
	// Usa las credenciales y región configuradas en el AWS CLI
	// Descomenta las siguientes líneas si prefieres esta opción:
	/*
		return &awscdk.Environment{
			Account: jsii.String(os.Getenv("CDK_DEFAULT_ACCOUNT")),
			Region:  jsii.String(os.Getenv("CDK_DEFAULT_REGION")),
		}
	*/
}
