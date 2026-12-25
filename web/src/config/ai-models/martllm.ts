import { AIChatModelCard } from '@/types/ai-model';
// https://martllm.com/models
const martllmChatModels: AIChatModelCard[] = [
  {
    abilities: {
      functionCall: true,
      reasoning: true,
    },
    contextWindowTokens: 1_000_000,
    displayName: 'DeepSeek V4 Flash',
    enabled: true,
    id: 'deepseek/deepseek-v4-flash',
    type: 'chat',
  },
  {
    abilities: {
      functionCall: true,
      reasoning: true,
    },
    contextWindowTokens: 1_000_000,
    displayName: 'DeepSeek V4 Pro',
    enabled: true,
    id: 'deepseek/deepseek-v4-pro',
    type: 'chat',
  },
  {
    abilities: {
      functionCall: true,
      reasoning: true,
      vision: true,
    },
    contextWindowTokens: 1_048_576,
    displayName: 'DeepSeek V4.1 Flash',
    enabled: true,
    id: 'deepseek/deepseek-v4.1-flash',
    type: 'chat',
  },
  {
    abilities: {
      functionCall: true,
      reasoning: true,
      vision: true,
    },
    contextWindowTokens: 1_048_576,
    displayName: 'Gemini 3.8 Flash',
    enabled: true,
    id: 'google/gemini-3.8-flash',
    type: 'chat',
  },
  {
    abilities: {
      functionCall: true,
      reasoning: true,
    },
    contextWindowTokens: 1_000_000,
    displayName: 'GLM 5.3',
    enabled: true,
    id: 'z-ai/glm-5.3',
    type: 'chat',
  },
  {
    abilities: {
      functionCall: true,
      reasoning: true,
      vision: true,
    },
    contextWindowTokens: 1_048_576,
    displayName: 'Kimi K3.1 Pro',
    enabled: true,
    id: 'moonshotai/kimi-k3.1-pro',
    type: 'chat',
  },
  {
    abilities: {
      functionCall: true,
      reasoning: true,
    },
    contextWindowTokens: 256_000,
    displayName: 'Qwen3.7 Max',
    enabled: true,
    id: 'qwen/qwen3.7-max',
    type: 'chat',
  },
];

export const allModels = [...martllmChatModels];

export default allModels;
