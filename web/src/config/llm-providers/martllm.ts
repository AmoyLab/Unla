import { ModelProviderCard } from '@/types/llm';

// ref https://martllm.com/models
const MartLLM: ModelProviderCard = {
  chatModels: [
    {
      contextWindowTokens: 1_000_000,
      description: 'DeepSeek V4 Flash，通过 MartLLM 提供。',
      displayName: 'DeepSeek V4 Flash',
      enabled: true,
      functionCall: true,
      id: 'deepseek/deepseek-v4-flash',
      reasoning: true,
    },
    {
      contextWindowTokens: 1_000_000,
      description: 'DeepSeek V4 Pro，通过 MartLLM 提供。',
      displayName: 'DeepSeek V4 Pro',
      enabled: true,
      functionCall: true,
      id: 'deepseek/deepseek-v4-pro',
      reasoning: true,
    },
    {
      contextWindowTokens: 1_048_576,
      description: 'DeepSeek V4.1 Flash，通过 MartLLM 提供。',
      displayName: 'DeepSeek V4.1 Flash',
      enabled: true,
      functionCall: true,
      id: 'deepseek/deepseek-v4.1-flash',
      reasoning: true,
      vision: true,
    },
    {
      contextWindowTokens: 1_048_576,
      description: 'Gemini 3.8 Flash，通过 MartLLM 提供。',
      displayName: 'Gemini 3.8 Flash',
      enabled: true,
      functionCall: true,
      id: 'google/gemini-3.8-flash',
      reasoning: true,
      vision: true,
    },
    {
      contextWindowTokens: 1_000_000,
      description: 'GLM 5.3，通过 MartLLM 提供。',
      displayName: 'GLM 5.3',
      enabled: true,
      functionCall: true,
      id: 'z-ai/glm-5.3',
      reasoning: true,
    },
    {
      contextWindowTokens: 1_048_576,
      description: 'Kimi K3.1 Pro，通过 MartLLM 提供。',
      displayName: 'Kimi K3.1 Pro',
      enabled: true,
      functionCall: true,
      id: 'moonshotai/kimi-k3.1-pro',
      reasoning: true,
      vision: true,
    },
    {
      contextWindowTokens: 256_000,
      description: 'Qwen3.7 Max，通过 MartLLM 提供。',
      displayName: 'Qwen3.7 Max',
      enabled: true,
      functionCall: true,
      id: 'qwen/qwen3.7-max',
      reasoning: true,
    },
  ],
  checkModel: 'deepseek/deepseek-v4-flash',
  description:
    'MartLLM 提供一个兼容 OpenAI 和 Anthropic 的 API 密钥，可调用 DeepSeek、Gemini、GLM、Qwen、Kimi 等模型（不提供 Claude 和 OpenAI GPT 对话模型），模型 ID 采用 `vendor/model` 格式。无订阅，预付费。',
  id: 'martllm',
  modelList: { showModelFetcher: true },
  modelsUrl: 'https://martllm.com/models',
  name: 'MartLLM',
  proxyUrl: {
    placeholder: 'https://api.martllm.com/v1',
  },
  settings: {
    proxyUrl: {
      placeholder: 'https://api.martllm.com/v1',
    },
    sdkType: 'openai',
    showModelFetcher: true,
  },
  url: 'https://martllm.com',
};

export default MartLLM;
